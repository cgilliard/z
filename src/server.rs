use crate::auxiliary::{self, Aux, Leaves, Refused};
use crate::backend::FileBackend;
use crate::body::{self, Body};
use crate::chain::{self, Chain, Held, Named, Network, Proofs, Stored, Tip, Unverified};
use crate::chained::{Prover, Setup, Unproven};
use crate::config::NodeConfig;
use crate::consensus::{self, Consensus};
use crate::console::{self, Console, Ended};
use crate::display;
use crate::error::{Code, Error};
use crate::genesis;
use crate::hash::Digest;
use crate::header::Header;
use crate::kept::{self, Kept};
use crate::logger::{self, Config, Logger};
use crate::message::{self, Check, Cookie, Id, Message, Run};
use crate::mlkem;
use crate::name::{Name, Op};
use crate::names::Names;
use crate::onion::{self, Handshakes};
use crate::online::{Asked, Event, Online, Out};
use crate::outputs::Outputs;
use crate::pagestate::{Past, Snapshot};
use crate::pagewindow;
use crate::payment::{MEMO, Output, Transaction};
use crate::peers::{self, Limits, Outcome, Peer, Peers};
use crate::phrase;
use crate::pool::{self, Pool, Settled, Unwanted};
use crate::random;
use crate::relay::{Act, Notice, Relay, Values};
use crate::request::{self, Proved, Request, Requests};
use crate::routed::{Ctx, Listed, Moved, Plan, Routed, Sent};
use crate::sealed;
use crate::serve::{self, Serve};
use crate::slate::Slate;
use crate::slhdsa;
use crate::stats::{self, Gauges, Stats};
use crate::store::Store;
use crate::subname;
use crate::sync::{self, Keep, Object, Sync};
use crate::table::{self, Table};
use crate::target::Target;
use crate::terminal;
use crate::time::{self, Moment};
use crate::wallet::{self, Ask, Given, Wallet};
use crate::way::{self, Purpose};
use crate::work::{self, Params};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, ErrorKind, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

/// The fewest addresses that may wait to be put in the store, however
/// few peers the store is to have.
const MIN_PENDING: usize = 1024;

/// The line of dashes that sets the configuration apart in the main log.
const SPACER: &str = "----------------------------------------------------------------------------------------------------";

/// The name of the file of the store, in the directory of the data.
pub(crate) const STORE_FILE: &str = "store";
/// The file in the directory of the data that the pool is kept in
/// between one run of the node and the next ([`Pool::kept`]), and how
/// often it is written, in milliseconds, when the pool is other than it
/// was.
const POOL_FILE: &str = "pool";
const POOL_EVERY: u64 = 30_000;

/// How many nonces the miner tries before it looks whether the chain
/// has another last block, and how long it searches for one block
/// before it makes another, with a later time.
const TRIES_AT_ONCE: u64 = 4;
/// And with its table, which is hundreds of times as quick.
const TRIES_BY_TABLE: u64 = 1 << 10;

/// How many items of a table that is read are made again, to see that
/// it is one ([`Table::sound`]).
const TABLE_LOOKS: u64 = 64;
/// How often it is told of how far a table that is being made has
/// come.
const TABLE_TOLD: Duration = Duration::from_secs(10);
const MINE_FOR: Duration = Duration::from_secs(30);

/// How many commitments to names, past their time, a miner sweeps in
/// a block at the most.
const SWEEPS: usize = 16;
/// How many inputs a leaf of a block's proof has room for, and how
/// many bytes of a block's body are left for the transaction that pays
/// the miner. A miner takes no more of the pool for a block than as
/// many inputs as the leaves that it is to have could hold, before it
/// asks whoever proves how much of that those leaves do hold: and
/// where that is not known, as with no proofs, takes that.
const INPUTS_A_LEAF: usize = 15;
const REWARD_ROOM: usize = 1024;

/// How many things that were asked for in parts are kept as they were
/// made, to be given part by part: so that a peer that asks for
/// several blocks together has each made once.
const SERVED: usize = 8;
/// How many bytes of them are kept at the most: as many as sixteen full
/// blocks. (Pieces of the state are small, and more of them are kept:
/// [`sync::STATES_SERVED`].)
const SERVED_BYTES: usize = 16 * body::BLOCK_MOST;
/// How many bytes of what is not a block are kept at the most, apart
/// from the blocks ([`Kind`]): as many as four full blocks, some nine
/// hundred pieces of the state as they are where a fifth of the outputs
/// are unspent, and some two hundred of the most bytes.
const OTHERS_BYTES: usize = 4 * body::BLOCK_MOST;
/// How many things that are not blocks are kept at the most: as many as
/// fit in [`OTHERS_BYTES`] of such pieces, and no more, so that what is
/// small, as a transaction of the pool, is not looked through by the
/// hundred thousand. Not as few as are asked of a peer at once
/// ([`sync::STATES_SERVED`]): a node that takes the state of this one
/// asks for what was lost on the way a while after the rest of a piece
/// came, and asks for others meanwhile. Were no more kept than it asks
/// for at once, at the pace of a fast way (some two thousand pieces a
/// second) each would be kept for some twenty milliseconds, and what
/// was lost of it read again, whole, for each part asked for again: of
/// a large state taken from one peer, one piece in ten was read more
/// than once, some as many as thirteen times, and each time counted
/// against the host ([`READ_RATE`]). Kept so, each is kept for half a
/// second at that pace, and hardly one in ten thousand is read again.
const OTHERS_MOST: usize = 1024;

/// How many bytes of what is not kept already a host may have read for
/// it, to be given in parts, in a second, more than it is sent of them:
/// and in a while, at once. What it is sent, or has waiting to be sent,
/// makes up for what was read ([`Served::sent`]): so a peer that takes
/// all of what it has read, as one that takes the state of this node
/// alone does, piece after piece, is held by the node's pace and not by
/// this, however fast the node is let send ([`serve::DEFAULT_RATE`], or
/// what it is told). But a peer that asks for one part of each of many
/// blocks, or many pieces of the state, each a datagram, does not have
/// the node read and hash megabytes for each, all the time: it may have
/// no more read than it is sent, and this.
const READ_RATE: u64 = 16 << 20;
const READ_BURST: u64 = 3 * READ_RATE;
/// How many bytes a piece of the state is counted as having read, at
/// the least, however few it has: the trie is gone through for all of
/// its positions, those whose outputs were spent too, and that is not
/// nothing. But no more than a sixteenth of the most that a piece has
/// ([`sync::PIECE_MOST`]): so that a host that takes the state from
/// this node alone, where it has few outputs, is let have as many pieces
/// in a second (some four thousand) as the node sends parts of small
/// ones ([`serve::DEFAULT_RATE`]), and is held by what goes on the wire
/// and not by this. Counted as the most, a node that took a large state
/// from one peer took it at some two hundred and fifty pieces a second,
/// four times slower and more. (What is sent of a piece makes up for
/// what it is counted as, as of anything: [`READ_RATE`]. So a piece of
/// many outputs, which is sent whole, costs its peer nothing of this.)
const PIECE_LEAST: usize = sync::PIECE_MOST as usize / 16;
/// How many hosts are noted with what they had read before those that
/// owe nothing any more are let go of.
const READS_HOSTS: usize = 1024;

/// The things that were last asked for in parts, as they are sent:
/// each by what it is known by, with the first bytes of its hash, the
/// last that was asked for first. And how much each host had read for
/// it of late. The threads share it, and none holds it for longer than
/// it takes to look.
#[derive(Default)]
pub(crate) struct Served {
	/// Of each kind, apart ([`Kind`]).
	wholes: Mutex<[VecDeque<(Digest, Whole)>; 2]>,
	/// How many times something was forgotten: what was read before the
	/// last of them is not kept, being perhaps what was forgotten
	/// ([`Served::put`]).
	forgot: std::sync::atomic::AtomicU64,
	/// For each host that had something read of late: how many bytes
	/// it had read that are not yet made up for, by the rate, as of
	/// when (in milliseconds).
	reads: Mutex<HashMap<SocketAddr, (u64, u64)>>,
}

/// The state as it was after a block, for a node that begins from a
/// proof ([`Past`]).
type Then = Arc<Past<FileBackend>>;

/// What was read for a peer, to be given in parts ([`Listener::whole`]).
struct Read {
	bytes: Arc<Vec<u8>>,
	/// The least that it is counted as having been read, in bytes: where
	/// it was more work to read than it is long.
	least: usize,
	/// Which kind it is kept as, and how many things had been forgotten
	/// when it was read ([`Served::put_as`]): or nothing, where it is
	/// not kept, being of the peer alone.
	kept: Option<(Kind, u64)>,
}

/// A thing as it is sent in parts: the first bytes of its hash, and
/// its bytes.
type Whole = (Check, Arc<Vec<u8>>);

/// The kinds of what is kept to be given in parts, each kept apart, with
/// room of its own: so that many small things, as the pieces of the
/// state are, and the transactions of the pool, each of them a datagram
/// to ask for and little to read by the count of bytes, do not push out
/// the blocks, which are long to read again, for every peer that asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
	/// A block, as the chain has it.
	Block = 0,
	/// Anything else: a piece of the state, a transaction of the pool, a
	/// consensus file, or what wallets say through the node.
	Other = 1,
}

impl Served {
	/// What is known by `id`, if it is kept: and it is then the first of
	/// its kind.
	fn get(&self, id: &Digest) -> Option<Whole> {
		let mut served = self.wholes.lock().unwrap_or_else(PoisonError::into_inner);
		for served in served.iter_mut() {
			if let Some(at) = served.iter().position(|(of, _)| of == id) {
				let found = served.remove(at).expect("one that was found");
				let whole = (found.1.0, Arc::clone(&found.1.1));
				served.push_front(found);
				return Some(whole);
			}
		}
		None
	}

	/// Forgets what is known by `id`, if it is kept: by whoever has the
	/// chain, while it has it.
	fn forget(&self, id: &Digest) {
		let mut served = self.wholes.lock().unwrap_or_else(PoisonError::into_inner);
		self.forgot.fetch_add(1, Ordering::SeqCst);
		for served in served.iter_mut() {
			served.retain(|(of, _)| of != id);
		}
	}

	/// How many times something was forgotten: to be read with the chain
	/// held, before what is to be kept is read from it.
	fn forgotten(&self) -> u64 {
		self.forgot.load(Ordering::SeqCst)
	}

	/// Keeps `bytes`, known by `id`, which are not a block ([`Kind`]),
	/// and were read from the chain when `forgotten` things had been
	/// forgotten: as [`Served::put_as`] does. (For the tests, which put
	/// things by hand.)
	#[cfg(test)]
	fn put(&self, id: Digest, bytes: impl Into<Arc<Vec<u8>>>, forgotten: u64) -> Whole {
		self.put_as(Kind::Other, id, bytes, forgotten)
	}

	/// Keeps `bytes`, known by `id`, of the kind `kind`, which were read
	/// from the chain when `forgotten` things had been forgotten: unless
	/// something was forgotten since, which may be what they are. (They
	/// are read with the chain let go of, and hashed, which is long: a
	/// block that did not hold may be forgotten the while, and would else
	/// be kept again, and given.) What it is, as it is sent, either way.
	/// So many of a kind are kept, and so many bytes of it, at the most:
	/// and those of one kind are never put out for another.
	fn put_as(
		&self,
		kind: Kind,
		id: Digest,
		bytes: impl Into<Arc<Vec<u8>>>,
		forgotten: u64,
	) -> Whole {
		let bytes = bytes.into();
		let whole = (sync::check_of(&bytes), bytes);
		let mut served = self.wholes.lock().unwrap_or_else(PoisonError::into_inner);
		if self.forgotten() != forgotten {
			return whole;
		}
		let (count, most) = match kind {
			Kind::Block => (sync::STATES_SERVED.max(SERVED), SERVED_BYTES),
			Kind::Other => (OTHERS_MOST, OTHERS_BYTES),
		};
		let served = &mut served[kind as usize];
		// (Once: two threads may have read it at once.)
		served.retain(|(of, _)| *of != id);
		served.push_front((id, (whole.0, Arc::clone(&whole.1))));
		served.truncate(count);
		let mut bytes = 0;
		let within = served.iter().position(|(_, (_, of))| {
			bytes += of.len();
			bytes > most
		});
		// (The one that was asked for now is kept, however long.)
		let within = within.unwrap_or(served.len()).max(1);
		served.truncate(within);
		whole
	}

	/// The bytes that `from`'s host had read for it, and are not made up
	/// for, at `now` (in milliseconds).
	fn owed(reads: &HashMap<SocketAddr, (u64, u64)>, host: &SocketAddr, now: u64) -> u64 {
		let (owed, at) = reads.get(host).copied().unwrap_or((0, now));
		let made_up = READ_RATE.saturating_mul(now.saturating_sub(at)) / 1000;
		owed.saturating_sub(made_up)
	}

	/// Whether something that is not kept may be read for `from`, at
	/// `now` (in milliseconds).
	fn may_read(&self, from: &SocketAddr, now: u64) -> bool {
		let reads = self.reads.lock().unwrap_or_else(PoisonError::into_inner);
		Self::owed(&reads, &serve::host(from), now) < READ_BURST
	}

	/// Notes that `bytes` of what is given in parts were sent `to`, or
	/// wait to be, at `now`: so much of what was read for its host is
	/// made up for, as far as it owes any. (Nothing is owed it for them
	/// where it owes nothing: what it is sent of what is kept already
	/// earns it no reading after.)
	fn sent(&self, to: &SocketAddr, bytes: usize, now: u64) {
		if bytes == 0 {
			return;
		}
		let host = serve::host(to);
		let mut reads = self.reads.lock().unwrap_or_else(PoisonError::into_inner);
		if !reads.contains_key(&host) {
			return;
		}
		let owed = Self::owed(&reads, &host, now).saturating_sub(bytes as u64);
		reads.insert(host, (owed, now));
	}

	/// Notes that `bytes` were read for `from`, at `now`.
	fn read(&self, from: &SocketAddr, bytes: usize, now: u64) {
		let host = serve::host(from);
		let mut reads = self.reads.lock().unwrap_or_else(PoisonError::into_inner);
		let owed = Self::owed(&reads, &host, now).saturating_add(bytes as u64);
		reads.insert(host, (owed, now));
		// (Those of hosts that owe nothing any more are let go.)
		if reads.len() > READS_HOSTS {
			let made_up = |at: u64| READ_RATE.saturating_mul(now.saturating_sub(at)) / 1000;
			reads.retain(|_, (owed, at)| *owed > made_up(*at));
		}
	}
}

/// The chain, and what the node does about the chain's messages: which
/// the threads of the node share, one at a time.
///
/// Nothing that is long is done while it is held. The work of a
/// header is done, and the proof of a block checked, by the thread
/// that the header or the block came to, before it takes the chain:
/// which is then told what came of it ([`Chain::worked`],
/// [`Chain::verified`]). And the parts of a block are given from what
/// was read without it ([`Served`]).
pub(crate) struct Chained {
	pub(crate) chain: Chain,
	pub(crate) sync: Sync,
	/// The transactions that are in no block yet.
	pub(crate) pool: Pool,
	/// Whether the miner is to go on.
	pub(crate) mining: bool,
	/// The height that the miner goes on to and no further, if it is
	/// held to one: at which it stops as if it were told to, and makes
	/// no block after. Nothing in a node sets it: a test does, that is
	/// to have so many blocks and no more, however fast they are made,
	/// so that what it then looks at does not go by how long the
	/// looking took.
	pub(crate) mine_until: Option<u32>,
	/// Whether the miner, told to stop, has looked and stopped: so that
	/// the next block it makes is begun after whatever comes now. (True,
	/// of a node that has no miner.)
	pub(crate) idle: bool,
	/// The leaves that headers' miner's bytes are the root of: the
	/// node's own, and those of the last blocks.
	pub(crate) aux: Aux,
	/// The consensus files that the miners vote for in their leaves,
	/// and which is in force.
	pub(crate) consensus: Consensus,
	/// What the node holds of wallets, where it stands between them
	/// ([`crate::relay`]): none, where it does not.
	pub(crate) relay: Option<Relay>,
	/// The node's wallet online: reached at the nodes that stand
	/// between wallets, and paying and paid through them
	/// ([`crate::online`]). None, for a node with no wallet.
	pub(crate) online: Option<Online>,
	/// The seeds, in the order that they are given, each once it is
	/// looked up: where wallets are reached while no consensus file
	/// names relays.
	pub(crate) seeds: Vec<Option<SocketAddr>>,
	/// The ways through the node, and its wallet's: of onion mode
	/// ([`crate::routed`]).
	pub(crate) routed: Routed,
	/// The key that the node signs with as a relay of onion mode: its
	/// wallet's, where it relays and has one.
	pub(crate) relay_key: Option<slhdsa::SecretKey>,
	/// And its handshake keys, by which ways are opened through it
	/// ([`crate::onion`]).
	pub(crate) handshakes: Option<Handshakes>,
	/// What came and was put by until its signatures are checked, with
	/// the chain let go of ([`Aside`]).
	pub(crate) aside: Vec<Waits>,
	/// When each of the slates that came to the wallet of late was
	/// answered: no more are in a minute than so many ([`ASKED_A_MINUTE`],
	/// unless the node is told otherwise). Each answer is signed, which
	/// is a sixth of a second and more of work.
	pub(crate) asked: VecDeque<u64>,
	pub(crate) asked_most: usize,
	/// The same, of each invoice that is asked of again, by its number:
	/// as many a minute of each, so that one payer that asks again and
	/// again keeps no other payer of another invoice from being
	/// answered again. (None is kept of one asked of no more in a
	/// minute.)
	pub(crate) asked_again: HashMap<[u8; 16], VecDeque<u64>>,
	/// Of those that were not, how many were told of ([`Untold`]).
	pub(crate) untold: Untold,
	/// How long an invoice that the wallet makes is open, in seconds
	/// ([`crate::wallet::DEFAULT_INVOICE_FOR`], unless the node is told
	/// otherwise); and whether a slate that is of no invoice of the
	/// wallet's is answered, as any payment asked of it (unless it is told
	/// not to be: then only invoices are).
	pub(crate) invoice_for: u64,
	pub(crate) auto_receive: bool,
	/// What the names of relays that are no addresses were looked up as:
	/// none, of one that could not be; and when they were last looked up
	/// (in milliseconds), to be looked up again ([`RESOLVE_AGAIN`]).
	/// Where one is found is noted by [`Chained::found_at`], which has
	/// the relays that ways go through made again.
	pub(crate) resolved: HashMap<String, (Option<SocketAddr>, u64)>,
	/// The relays that ways go through, as they were last made
	/// ([`Chained::onion_relays`]).
	pub(crate) onion: Onion,
	/// The transactions of the node's wallet that were given to a relay
	/// to be told of, in onion mode, and that it has not said it took
	/// ([`Publishing`]): by their ids.
	pub(crate) publishing: HashMap<Digest, Publishing>,
	/// How many names under names the wallet is reached by, at the most;
	/// and when each name that it gave and that was not passed on was last
	/// given ([`crate::subname`]), by its point.
	pub(crate) max_names: usize,
	pub(crate) naming: HashMap<Digest, u64>,
	/// Where the pool is kept between runs, if it is ([`POOL_FILE`]); and
	/// when it was last written, and what it was then ([`Pool::mark`]).
	pub(crate) pool_file: Option<PathBuf>,
	pub(crate) pool_kept: (u64, (usize, usize, u64)),
	/// The last block of the chain that was told of in the main log, by
	/// its height and its id: so that when the chain comes to be more
	/// than a block on at once, the blocks between are told of too.
	pub(crate) told: (u32, Digest),
}

/// The relays that ways go through ([`Chained::onion_relays`]), as they
/// were last made, with what they were made of: the hash of the file in
/// force, whether it is held, the hashes of those that stand beside it,
/// and how many times a relay known by a name was found somewhere other
/// than before. They are made again only when one of those is other: so
/// not for each message, under the chain, from as many as four files of
/// [`consensus::MAX_RELAYS`] each.
#[derive(Default)]
pub(crate) struct Onion {
	of: Option<OnionOf>,
	relays: Arc<[Listed]>,
	found: u64,
}

/// What the relays of [`Onion`] were made of.
#[derive(PartialEq, Eq)]
struct OnionOf {
	now: Option<Digest>,
	held: bool,
	before: Vec<Option<Digest>>,
	found: u64,
}

/// A transaction of the wallet's, given along a way to a relay to be
/// told of as the relay's own ([`way::PUBLISH`]): so that nobody learns,
/// from the node that first told of it, whose it is. Its bytes, the
/// relay it was last given to, when, and how many it has been given to.
#[derive(Clone, Debug)]
pub(crate) struct Publishing {
	bytes: Vec<u8>,
	via: SocketAddr,
	at: u64,
	tries: u32,
}

/// How long a relay that was given a transaction to tell of is waited for
/// to say that it took it, in milliseconds, before another is given it;
/// and how many relays are given it before it is given up.
const PUBLISH_WAIT: u64 = 45_000;
const PUBLISH_TRIES: u32 = 3;

/// How long after a relay's name was looked up it is looked up again,
/// in milliseconds: where it could not be, and where it was, so that a
/// node that could not at first, as before its network was up, or whose
/// relay has moved, comes to have it where the others do.
const RESOLVE_AGAIN: (u64, u64) = (60_000, 600_000);

/// The longest transaction that goes along a way, as its bytes: what
/// goes along one is two bytes (that it is said, and that it is to be
/// told of), the transaction, and four bytes of its length. As long as
/// a node takes of a peer, unless it is told otherwise.
const PUBLISH_MOST: usize = way::SIZES[way::SIZES.len() - 1] - 6;

impl Chained {
	/// Whether the miner is to go on now: it is told to, and the chain
	/// is under the height that it is held to, if it is held to one.
	pub(crate) fn mines(&self) -> bool {
		self.mining
			&& self
				.mine_until
				.is_none_or(|until| self.chain.height() < until)
	}

	/// The relays of `file`, where it is of onion mode, that are known
	/// where they are: an address as it is written, or a name as it was
	/// looked up.
	fn relays_of(&self, file: Option<&consensus::File>) -> Vec<Listed> {
		let all = self.all_relays_of(file);
		all.into_iter()
			.filter_map(|(id, at)| Some((id, at?)))
			.collect()
	}

	/// The same, each in its place in the file: where it is, if that is
	/// known. Wallets are reached at places in the file, and so at the
	/// same relays by every node, whichever of them it knows where they
	/// are ([`Chained::reached_at`]).
	fn all_relays_of(&self, file: Option<&consensus::File>) -> Vec<(Digest, Option<SocketAddr>)> {
		let Some(file) = file.filter(|file| file.mode == consensus::Mode::Onion) else {
			return Vec::new();
		};
		let at = |addr: &String| {
			let written = addr.parse::<SocketAddr>().ok();
			written.or_else(|| self.resolved.get(addr).and_then(|(at, _)| *at))
		};
		(file.relays.iter())
			.map(|relay| (relay.id, at(&relay.addr)))
			.collect()
	}

	/// The relays of the file in force, and of the one before it while a
	/// change lasts, each in its place ([`Chained::all_relays_of`]); and
	/// whether whoever sends goes by the one before still.
	fn all_listed(&self) -> AllListed {
		let now = self.all_relays_of(self.consensus.current().0.file.as_ref());
		match self.consensus.before(self.chain.height()) {
			Some((_, _, preferred)) => (
				now,
				self.all_relays_of(self.consensus.before_file()),
				!preferred,
			),
			None => (now, Vec::new(), false),
		}
	}

	/// The relays of the file in force, and of the one before it while a
	/// change lasts; and whether whoever sends goes by the one before
	/// still, the new one being not yet preferred
	/// ([`consensus::Consensus::before`]). None of a file of init mode.
	pub(crate) fn listed(&self) -> (Vec<Listed>, Vec<Listed>, bool) {
		let now = self.relays_of(self.consensus.current().0.file.as_ref());
		match self.consensus.before(self.chain.height()) {
			Some((_, _, preferred)) => (
				now,
				self.relays_of(self.consensus.before_file()),
				!preferred,
			),
			None => (now, Vec::new(), false),
		}
	}

	/// The relays of the file in force and of every one that stands
	/// beside it while a change lasts ([`consensus::Consensus::before_files`]):
	/// those that ways go through. Each once, by its id: the first file
	/// that has it says where it is. Made again only when what they are
	/// made of is other ([`Onion`]): else they are as they were.
	pub(crate) fn onion_relays(&mut self) -> Arc<[Listed]> {
		let (current, _) = self.consensus.current();
		let now = current.winner.map(|(hash, _)| hash);
		let held = current.file.is_some();
		let found = self.onion.found;
		let same = self.onion.of.as_ref().is_some_and(|of| {
			(of.now, of.held, of.found) == (now, held, found)
				&& of.before.iter().copied().eq(self.consensus.before_hashes())
		});
		if same {
			return Arc::clone(&self.onion.relays);
		}
		let mut all = self.relays_of(current.file.as_ref());
		let mut seen: HashSet<Digest> = all.iter().map(|relay| relay.0).collect();
		for file in self.consensus.before_files() {
			for relay in self.relays_of(file) {
				if seen.insert(relay.0) {
					all.push(relay);
				}
			}
		}
		let before = self.consensus.before_hashes().collect();
		self.onion.of = Some(OnionOf {
			now,
			held,
			before,
			found,
		});
		self.onion.relays = Arc::from(all);
		Arc::clone(&self.onion.relays)
	}

	/// The relay known by the name `name` was looked up at `now`, and
	/// found at `at`, if it was: where it was found before is kept where
	/// it was not now. Where it is found otherwise than before, the
	/// relays that ways go through are made again ([`Onion`]).
	pub(crate) fn found_at(&mut self, name: String, at: Option<SocketAddr>, now: u64) {
		let entry = self.resolved.entry(name).or_insert((None, now));
		let at = at.or(entry.0);
		if at != entry.0 {
			entry.0 = at;
			self.onion.found += 1;
		}
	}

	/// The names of relays of the files that are no addresses, and are to
	/// be looked up at `now`: that have not been, or not for a while
	/// ([`RESOLVE_AGAIN`]).
	pub(crate) fn unresolved(&self, now: u64) -> Vec<String> {
		let (current, _) = self.consensus.current();
		let files = current
			.file
			.iter()
			.chain(self.consensus.before_files().flatten());
		let names = files.flat_map(|file| file.relays.iter().map(|relay| relay.addr.clone()));
		let due = |addr: &String| {
			addr.parse::<SocketAddr>().is_err() && resolve_due(self.resolved.get(addr), now)
		};
		let mut names: Vec<String> = names.filter(due).collect();
		names.sort();
		names.dedup();
		names
	}

	/// Whether whoever sends goes to a wallet by ways, through the relays
	/// of onion mode: and not to the seeds.
	pub(crate) fn by_ways(&self) -> bool {
		!self.sending().is_empty()
	}

	/// A relay to give a transaction of the wallet's to, to be told of
	/// ([`Publishing`]): drawn by chance of those that whoever sends goes
	/// by, and not the one at `but`, while there are others.
	fn publisher(&self, but: Option<SocketAddr>) -> Option<Listed> {
		let mut relays = self.sending();
		if relays.iter().any(|relay| Some(relay.1) != but) {
			relays.retain(|relay| Some(relay.1) != but);
		}
		let drawn = chance()?;
		let at = u64::from_le_bytes(drawn[..8].try_into().expect("eight bytes"));
		relays.get(at as usize % relays.len().max(1)).copied()
	}

	/// The relays that whoever sends goes by: those in force, or in the
	/// first blocks of a change, those of the file before. None, of init
	/// mode.
	fn sending(&self) -> Vec<Listed> {
		match self.listed() {
			(_, before, true) => before,
			(now, _, _) => now,
		}
	}

	/// The nodes that the wallet of the id `id` is reached at now, by
	/// whoever sends to it: of the relays that are gone by
	/// ([`Chained::sending`]), or else of the seeds that are looked up,
	/// those that its id and the chain's height choose
	/// ([`sealed::reached_points`]).
	pub(crate) fn reached_at(&self, id: &Digest) -> Vec<SocketAddr> {
		let height = self.chain.height();
		let relays = match self.all_listed() {
			(_, before, true) => before,
			(now, _, _) => now,
		};
		if !relays.is_empty() {
			// (By the places in the file: one whose name could not be
			// looked up is not gone to, and the others are where they are
			// for every node.)
			let points = points_of(&relays, id, height);
			return points.into_iter().map(|point| point.1).collect();
		}
		let seeds: Vec<SocketAddr> = self.seeds.iter().flatten().copied().collect();
		let points = sealed::reached_points(id, height, seeds.len());
		points.into_iter().map(|point| seeds[point]).collect()
	}

	/// Where this node's wallet, of the id `id`, is to be reached, by the
	/// peers `peers`: at relays of the file in force and of every one
	/// that stands beside it, by ways; and at the seeds, as they are,
	/// where a file of init mode is in force, or stands beside it while
	/// a change lasts.
	pub(crate) fn own_points(
		&self,
		id: &Digest,
		peers: &[SocketAddr],
	) -> (Vec<Listed>, Vec<SocketAddr>) {
		let height = self.chain.height();
		let now = self.all_relays_of(self.consensus.current().0.file.as_ref());
		let before = self.consensus.before_files();
		let before: Vec<_> = before.map(|file| self.all_relays_of(file)).collect();
		let mut by_ways: Vec<Listed> = Vec::new();
		for list in std::iter::once(&now).chain(&before) {
			for point in points_of(list, id, height) {
				if !by_ways.contains(&point) {
					by_ways.push(point);
				}
			}
		}
		let init = now.is_empty() || before.iter().any(Vec::is_empty);
		let seeds: Vec<SocketAddr> = self.seeds.iter().flatten().copied().collect();
		let direct = match init {
			true => sealed::reached_points(id, height, seeds.len())
				.into_iter()
				.map(|point| seeds[point])
				.filter(|seed| peers.contains(seed))
				.collect(),
			false => Vec::new(),
		};
		(by_ways, direct)
	}
}

/// The relays of the file in force and of the one before, each in its
/// place, and whether the one before is gone by ([`Chained::all_listed`]).
type AllListed = (
	Vec<(Digest, Option<SocketAddr>)>,
	Vec<(Digest, Option<SocketAddr>)>,
	bool,
);

/// The relays of `relays`, each in its place in a file, that the wallet
/// of the id `id` is reached at, at the height `height`: chosen by their
/// places ([`sealed::reached_points`]), so that every node chooses the
/// same, and those of them that it knows where they are.
fn points_of(relays: &[(Digest, Option<SocketAddr>)], id: &Digest, height: u32) -> Vec<Listed> {
	let points = sealed::reached_points(id, height, relays.len());
	let point = |point: usize| relays[point].1.map(|at| (relays[point].0, at));
	points.into_iter().filter_map(point).collect()
}

/// Whether a relay's name, which was last looked up as `looked` if it
/// has been, is to be looked up at `now` ([`RESOLVE_AGAIN`]).
fn resolve_due(looked: Option<&(Option<SocketAddr>, u64)>, now: u64) -> bool {
	let again = |(at, when): &(Option<SocketAddr>, u64)| {
		let wait = match at {
			Some(_) => RESOLVE_AGAIN.1,
			None => RESOLVE_AGAIN.0,
		};
		now.saturating_sub(*when) >= wait
	};
	looked.is_none_or(again)
}

/// What a node's wallet and relay act through: the chain's messages
/// (for what is asked for), the relay and the wallet online if there
/// are, the ways, the key the node relays by, and the relays of the
/// files in force.
struct Through<'a> {
	sync: &'a mut Sync,
	relay: &'a mut Option<Relay>,
	online: &'a mut Option<Online>,
	routed: &'a mut Routed,
	handshakes: &'a Option<Handshakes>,
	/// What is put by until signatures are checked with the chain let
	/// go of ([`Aside`]).
	aside: &'a mut Vec<Waits>,
	relays: &'a [Listed],
	/// What each name stands for on the chain: for the relay, to check
	/// the certificates of names under names ([`crate::subname`]).
	values: Values<'a>,
}

/// The message that carries `sent` to the neighbour it is for: none, if
/// that neighbour is no peer.
fn stepped(reachable: &[(SocketAddr, Cookie)], sent: Sent) -> Option<(SocketAddr, Message)> {
	match sent {
		Sent::Whole(step) => {
			let echo = sync::echo(reachable, &step.to)?;
			let message = Message::Step {
				echo,
				circuit: step.circuit,
				kind: step.kind,
				count: step.count,
				bytes: step.bytes,
			};
			Some((step.to, message))
		}
		Sent::Told {
			to,
			circuit,
			kind,
			count,
			hash,
			length,
		} => {
			let echo = sync::echo(reachable, &to)?;
			let message = Message::Carry {
				echo,
				circuit,
				kind,
				count,
				hash,
				length,
			};
			Some((to, message))
		}
	}
}

/// Something that came, put by until the signatures in it are checked:
/// which is a thousand hashes and more each, and is not done with the
/// chain held. Whoever has let go of the chain checks them
/// ([`Listener::aside`]), and what was put by comes again, to find them
/// checked.
pub(crate) enum Aside {
	/// Said at the end of a way, to the relay or to the wallet.
	Moved(Moved),
	/// A step of a way of this node's, with a relay's certificate.
	Step(SocketAddr, (u64, u8, u64), Vec<u8>),
	/// A sealed answer to the wallet: from whom, and its id.
	Sealed(SocketAddr, Digest, Vec<u8>),
	/// An announcement that came whole of a peer.
	Came((Object, Digest, Vec<u8>, SocketAddr)),
}

/// What is to be done for something that was put by, with the chain
/// let go of: a signature checked, or something of the agreeing of
/// keys made ([`crate::onion::Bench`]).
pub(crate) enum Todo {
	Check(slhdsa::Check),
	Make(onion::Work),
}

/// What was put by, and what is to be done for it.
pub(crate) type Waits = (Aside, Vec<Todo>);

/// What the wallet online and the relay say is to be done, `outs` and
/// `acts`, and what came along ways, `moved`: done, and all that comes
/// of it, until nothing more does. What the wallet says to a relay of
/// onion mode goes along a way ([`Routed::wallet`]); what is said at the
/// end of a way through this node is the relay's
/// ([`Routed::at_point`]); and what the end of a way of this node's says
/// is the wallet's ([`Routed::from_point`]). The messages to send, and
/// what the wallet is to do, are given.
fn said(
	through: Through,
	reachable: &[(SocketAddr, Cookie)],
	(outs, acts): (Vec<Out>, Vec<Act>),
	moved: Vec<Moved>,
	now: u64,
) -> (Vec<(SocketAddr, Message)>, Vec<Event>) {
	let Through {
		sync,
		relay,
		online,
		routed,
		handshakes,
		aside,
		relays,
		values,
	} = through;
	let onion = |addr: &SocketAddr| relays.iter().find(|relay| relay.1 == *addr).copied();
	let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
	let mut random = chance;
	let mut ctx = Ctx {
		handshakes: handshakes.as_ref(),
		listed: &listed,
		chance: &mut random,
	};
	let (mut send, mut events) = (Vec::new(), Vec::new());
	let (mut direct, mut queue, mut acts) = (outs, moved, acts);
	if let Some(online) = online.as_mut() {
		let (outs, moved, more) = routed.wallet(
			online,
			std::mem::take(&mut direct),
			(&onion, values),
			&mut ctx,
			now,
		);
		(direct, events) = (outs, more);
		queue.extend(moved);
		// With relays of onion mode, all that the wallet says goes along
		// ways: nothing of it from the node's own address, as to a
		// relay that is listed no longer, or a seed. Else what is due
		// to one that the file lists no more, and so has no way to it,
		// goes as it would in init mode, and that node has whose wallet
		// it is.
		if !relays.is_empty() {
			direct.clear();
		}
	}
	loop {
		let (moved, rest) = routed.down(std::mem::take(&mut acts), now);
		queue.extend(moved);
		// A transaction to be told of, which came at the end of a way: the
		// node's to do.
		let (publish, rest): (Vec<Act>, Vec<Act>) = rest
			.into_iter()
			.partition(|act| matches!(act, Act::Publish(..)));
		for act in publish {
			if let Act::Publish(way, bytes) = act {
				events.push(Event::Publish(way, bytes));
			}
		}
		send.extend(carried(
			sync,
			reachable,
			(std::mem::take(&mut direct), rest),
			now,
		));
		let Some(moved) = queue.pop() else {
			break;
		};
		// A wallet's announcement, said to this node as a relay or to its
		// wallet: its signatures are checked with the chain let go of, if
		// they have not been, and it comes again then.
		let announced = match &moved {
			Moved::Point(_, said) => said.strip_prefix(&[way::HERE]),
			Moved::Wallet(_, _, said) => said.strip_prefix(&[way::ANNOUNCED]),
			Moved::Send(_) => None,
		};
		let unchecked = announced.map_or_else(Vec::new, subname::unchecked);
		if !unchecked.is_empty() {
			let checks = unchecked.into_iter().map(Todo::Check).collect();
			aside.push((Aside::Moved(moved), checks));
			continue;
		}
		match moved {
			Moved::Send(sent) => send.extend(stepped(reachable, sent)),
			Moved::Point(way, said) => {
				if let Some(relay) = relay.as_mut() {
					let (moved, more) = routed.at_point(relay, way, &said, values, now);
					queue.extend(moved);
					acts.extend(more);
				}
			}
			Moved::Wallet(purpose, point, said) => {
				if let Some(online) = online.as_mut() {
					let (outs, moved, more) = routed.from_point(
						online,
						(purpose, point, &said),
						(&onion, values),
						&mut ctx,
						now,
					);
					direct.extend(outs);
					queue.extend(moved);
					events.extend(more);
				}
			}
		}
	}
	// What was put by on the way, a signature being unchecked: an answer
	// to the wallet, or a step of a way that carries a relay's
	// certificate.
	if let Some(online) = online.as_mut() {
		let put_by = online.take_unchecked().into_iter();
		aside.extend(put_by.map(|(from, id, bytes, check)| {
			(Aside::Sealed(from, id, bytes), vec![Todo::Check(check)])
		}));
	}
	let put_by = routed.take_again().into_iter();
	aside.extend(
		put_by.map(|(from, step, bytes, work)| {
			(Aside::Step(from, step, bytes), vec![Todo::Make(work)])
		}),
	);
	(send, events)
}

/// Gives the certificate `cert` of the name under a name of `point` to
/// the wallet it names, as `given` says: held at once, if that is this
/// wallet; or sent to it, as a payment is ([`Online::give`]). What is
/// told of it.
///
/// The wallet and the chain are taken one after the other, and never
/// both: what the wallet keeps, it writes to its file, which is not done
/// with the chain held.
pub(crate) fn give_cert(
	wallet: &Purse,
	chain: &Shared,
	reachable: &[(SocketAddr, Cookie)],
	(point, given): (Digest, Given),
	cert: Vec<u8>,
	now: u64,
) -> Option<String> {
	let (own, most) = {
		let guard = chained(chain);
		(guard.online.as_ref().map(Online::id)?, guard.max_names)
	};
	if given.holder == own {
		let held = wallet::Held {
			seq: given.seq,
			expires: given.expires,
			cert: cert.clone(),
		};
		{
			let mut wallet = purse(wallet);
			wallet.hold_name(point, held, most);
			let _ = wallet.give_name(
				point,
				Given {
					given: true,
					..given
				},
			);
		}
		chained(chain).online.as_mut()?.hold(point, cert);
		return None;
	}
	let mut guard = chained(chain);
	let mut nodes = guard.reached_at(&given.holder);
	if !guard.by_ways() {
		nodes.retain(|node| reachable.iter().any(|(at, _)| at == node));
	}
	let sent = guard.online.as_mut()?.give(given.holder, cert, nodes, now);
	sent.err().map(|why| {
		format!(
			"Name {}@{} is not given to wallet {} now, and is given again later: {}",
			given.label,
			given.name,
			crate::address::short(&given.holder),
			why
		)
	})
}

/// Whether a transaction that does not hold for `refused` is none of
/// anyone's: unsigned, not whole, or paying out other than it takes in.
/// (Not one that holds no longer, or not yet, as an honest one may.)
fn condemns_transaction(refused: &crate::logic::Refused) -> bool {
	use crate::logic::Refused as Why;
	matches!(
		refused,
		Why::Unsigned
			| Why::Signers
			| Why::Closed
			| Why::Amounts
			| Why::NoAmount
			| Why::NotWhole
			| Why::Covered
			| Why::NoneLeft
			| Why::InputsLeft
			| Why::OutputsLeft
			| Why::Policies
			| Why::NoLeaf
	)
}

/// What a payment by slate is known by, as it is told of: the first
/// four bytes of the slate's id.
fn payment(slate: &Slate) -> String {
	display::hex(&slate.id[..4])
}

/// What the relay does, `acts`, as the debug lines of the main log say
/// it: each with whom it is to.
fn acted(acts: &[Act]) -> String {
	let told = |act: &Act| match act {
		Act::Fetch(of, _, id) => format!("{} asked of {}", display::hex(&id[..4]), of),
		Act::Offer(to, _, id, len) => {
			format!(
				"{} offered on to {} ({} bytes)",
				display::hex(&id[..4]),
				to,
				len
			)
		}
		Act::Notice(to, id, notice) => {
			format!(
				"{} told {} that it was {}",
				to,
				display::hex(&id[..4]),
				notice.name()
			)
		}
		Act::Say((before, _), _) => format!("said down a way, by {}", before),
		Act::Publish((before, _), _) => format!("published down a way, by {}", before),
	};
	match acts.is_empty() {
		true => "nothing done".to_string(),
		false => acts.iter().map(told).collect::<Vec<_>>().join("; "),
	}
}

/// Random bytes, where a wallet online wants them: none, if the system
/// gives none.
fn chance() -> Option<[u8; 32]> {
	random::bytes::<32>().ok()
}

/// The file that a relay's last handshake key is kept in, with its
/// certificate: so that a relay that begins again has it, and signs no
/// other until that one is a day old.
const HANDSHAKE_FILE: &str = "handshake";

/// What signs for the wallet, beside: its announcements, and of a node
/// that relays, the certificates of its handshake keys.
struct Signer {
	wallet: Purse,
	relays: bool,
	/// Where the last handshake key is kept.
	kept: PathBuf,
}

impl Signer {
	/// Keeps the handshake keys `handshakes`, in a file for the node
	/// alone to read. (Not kept, the relay makes another when it begins
	/// again, and is none the worse.)
	fn keep_key(&self, kept: &[u8]) {
		use std::io::Write;
		let _ = fs::remove_file(&self.kept);
		if let Ok(mut file) = crate::platform::private(&self.kept) {
			let _ = file.write_all(kept);
		}
	}

	/// Makes the wallet's key that signs, and has the wallet online
	/// with it; and, of a node that relays, has its handshake key: the
	/// one kept, if it holds yet, or a new one. The key that signs, if
	/// the wallet is online.
	fn begin(&self, shared: &Shared) -> Option<slhdsa::SecretKey> {
		let identity = signing_key(&self.wallet);
		let mut random = chance;
		let mut online = Online::new(identity.clone(), time::now(), &mut random)?;
		let held: Vec<(Digest, Vec<u8>)> = (purse(&self.wallet).held_names().iter())
			.map(|(point, held)| (*point, held.cert.clone()))
			.collect();
		for (point, cert) in held {
			online.hold(point, cert);
		}
		online.beside();
		let handshakes = self.relays.then(|| {
			let (id, now) = (online.id(), time::now() / 1000);
			let kept = fs::read(&self.kept).ok();
			let kept = kept.and_then(|bytes| onion::Held::from_bytes(&bytes, &id, now));
			let made = kept.is_none();
			let handshakes = kept.or_else(|| handshake(&identity)).map(Handshakes::new);
			if let Some(handshakes) = handshakes.as_ref().filter(|_| made) {
				self.keep_key(&handshakes.kept());
			}
			handshakes
		});
		online.defer();
		let mut guard = chained(shared);
		guard.online = Some(online);
		guard.relay_key = self.relays.then(|| identity.clone());
		guard.handshakes = handshakes.flatten();
		Some(identity)
	}

	/// Signs what the wallet has to be signed, for as long as the node
	/// runs: looked for twice a second. And a relay's handshake key is
	/// made anew when it is due.
	fn keep(&self, identity: Option<slhdsa::SecretKey>, shared: Weak<Mutex<Chained>>) {
		let Some(identity) = identity else {
			return;
		};
		loop {
			thread::sleep(Duration::from_millis(500));
			let Some(shared) = shared.upgrade() else {
				return;
			};
			let now = time::now();
			// Keys, made with nothing held: one for the wallet to seal to,
			// when another is due, and as many as the ways that the node
			// opens are to have ready.
			let (renews, wanted) = {
				let guard = chained(&shared);
				let renews = (guard.online.as_ref()).is_some_and(|online| online.renews(now));
				(renews, guard.routed.keys_wanted())
			};
			let key = || {
				random::bytes::<64>()
					.ok()
					.map(|chance| mlkem::keygen(&chance))
			};
			let sealed_to = renews.then(key).flatten();
			let ready: Vec<mlkem::SecretKey> = (0..wanted).filter_map(|_| key()).collect();
			let (jobs, due) = {
				let mut guard = chained(&shared);
				guard.routed.stock(ready);
				let due = (guard.handshakes.as_ref()).is_some_and(|held| held.due(now / 1000));
				let jobs = (guard.online.as_mut()).map(|online| online.jobs(now, sealed_to));
				(jobs.unwrap_or_default(), due)
			};
			for job in jobs {
				let announce = job.signed(&identity);
				if let Some(online) = chained(&shared).online.as_mut() {
					online.done(job, announce);
				}
			}
			let next = due.then(|| handshake(&identity)).flatten();
			if let Some(next) = next {
				// (Kept in its file once the chain is let go of.)
				let kept = (chained(&shared).handshakes.as_mut()).map(|handshakes| {
					handshakes.renew(next, now / 1000);
					handshakes.kept()
				});
				if let Some(kept) = kept {
					self.keep_key(&kept);
				}
			}
		}
	}
}

/// A handshake key of the relay whose key that signs is `identity`,
/// from now: made and signed, which is a third of a second's work.
fn handshake(identity: &slhdsa::SecretKey) -> Option<onion::Held> {
	let chance = random::bytes::<64>().ok()?;
	Some(onion::Held::new(identity, &chance, time::now() / 1000))
}

/// The messages that what a wallet online and a relay say is to be
/// done come to, each to the peer it is for, with the echo that peer
/// gave: and what is to be asked for, asked for, as the parts of
/// anything are ([`Sync::fetch_object`]). What is for a node that is no
/// peer is not sent.
fn carried(
	sync: &mut Sync,
	reachable: &[(SocketAddr, Cookie)],
	(outs, acts): (Vec<Out>, Vec<Act>),
	now: u64,
) -> Vec<(SocketAddr, Message)> {
	let mut send = Vec::new();
	let fetch = |sync: &mut Sync, of: SocketAddr, object: Object, hash: &Digest| {
		let asked = sync.fetch_object(reachable, (object, hash), Some(of), now);
		asked.send
	};
	for out in outs {
		let (to, message) = match out {
			Out::Session(to, id, seq, hash, length) => {
				let say = |echo| Message::Session {
					echo,
					id,
					seq,
					hash,
					length,
				};
				(to, sync::echo(reachable, &to).map(say))
			}
			Out::GetAnnounce(to, id) => {
				let say = |echo| Message::GetAnnounce { echo, id };
				(to, sync::echo(reachable, &to).map(say))
			}
			Out::Offer(to, whom, id, length) => {
				let say = |echo| Message::Offer {
					echo,
					to: whom,
					id,
					length,
				};
				(to, sync::echo(reachable, &to).map(say))
			}
			Out::Notice(to, id, notice) => {
				let say = |echo| Message::Notice {
					echo,
					id,
					what: notice.code(),
				};
				(to, sync::echo(reachable, &to).map(say))
			}
			Out::Fetch(of, object, hash) => {
				send.extend(fetch(sync, of, object, &hash));
				continue;
			}
		};
		send.extend(message.map(|message| (to, message)));
	}
	for act in acts {
		match act {
			Act::Fetch(of, object, hash) => send.extend(fetch(sync, of, object, &hash)),
			Act::Offer(to, whom, id, length) => {
				let say = |echo| Message::Offer {
					echo,
					to: whom,
					id,
					length,
				};
				send.extend(sync::echo(reachable, &to).map(|echo| (to, say(echo))));
			}
			Act::Notice(to, id, notice) => {
				let say = |echo| Message::Notice {
					echo,
					id,
					what: notice.code(),
				};
				send.extend(sync::echo(reachable, &to).map(|echo| (to, say(echo))));
			}
			// (What is said down a way is the way's, and what is to be told
			// of the node's: [`said`].)
			Act::Say(..) | Act::Publish(..) => {}
		}
	}
	send
}

/// What a wallet online and a relay are to do of what came whole of
/// the peer `from`: an announcement, which the relay asked for or the
/// wallet did, to pay; or a sealed message, for the wallet, or for the
/// relay to pass on.
fn came_whole(
	(relay, online): (&mut Option<Relay>, &mut Option<Online>),
	(object, hash, bytes, from): (Object, Digest, Vec<u8>, SocketAddr),
	values: Values,
	now: u64,
) -> (Vec<Out>, Vec<Act>, Vec<Event>) {
	let (mut outs, mut acts, mut events) = (Vec::new(), Vec::new(), Vec::new());
	if let Some(online) = online {
		let (out, event) = match object {
			Object::Announce => {
				online.announcement(from, (&hash, &bytes), values, now, &mut chance)
			}
			Object::Sealed => online.sealed(from, &hash, &bytes, now),
			Object::File | Object::Step => (Vec::new(), Vec::new()),
		};
		outs.extend(out);
		events.extend(event);
	}
	if let Some(relay) = relay {
		match object {
			Object::Announce => {
				let heard = relay.announced(from, &hash, bytes, values, now);
				if heard == crate::relay::Heard::Forged {
					events.push(Event::Misled(from));
				}
			}
			Object::Sealed => acts.extend(relay.came(from, &hash, bytes, now)),
			Object::File | Object::Step => {}
		}
	}
	(outs, acts, events)
}

/// The chain as the threads share it.
pub(crate) type Shared = Arc<Mutex<Chained>>;

/// The wallet as the threads share it. A thread that has both this
/// and the chain takes this first.
pub(crate) type Purse = Arc<Mutex<Wallet>>;

/// The wallet, with no other thread at it meanwhile.
/// The key that the wallet signs with on the message layer: made with
/// the wallet let go of, which is a tenth of a second's work and more
/// the first time, and nothing after.
pub(crate) fn signing_key(wallet: &Purse) -> slhdsa::SecretKey {
	let seed = purse(wallet).identity_seed();
	sealed::identity_of(&seed)
}

/// The wallet's answer to `slate`, at `now` (in seconds), with its
/// receipt ([`Wallet::answer`]): what the name that the slate is paid to
/// stands for is looked up on the chain first, and the receipt signed
/// last, with neither the wallet nor the chain held. A signature is a
/// third of a second and more to make.
pub(crate) fn answer_slate(
	wallet: &Purse,
	chain: &Shared,
	slate: &Slate,
	now: u64,
) -> Result<Slate, crate::wallet::Unable> {
	let name = Wallet::paid_name(&slate.name);
	let stands = name.as_ref().and_then(|name| {
		let guard = chained(chain);
		guard.chain.names().record(name).map(|record| record.value)
	});
	let value = |asked: &Name| (Some(asked) == name.as_ref()).then_some(stands).flatten();
	let (answer, digest) = purse(wallet).answer_unsigned(slate, &value, now)?;
	let receipt = crate::proofs::Receipt::signed(&signing_key(wallet), &digest);
	Ok(Slate {
		receipt: Some(receipt),
		..answer
	})
}

/// The transaction that finishes the payment of `slate`, which is
/// answered ([`Wallet::finish`]): the receipt checked and the wallet's
/// own word signed with the wallet let go of.
pub(crate) fn finish_slate(
	wallet: &Purse,
	slate: &Slate,
	to: Option<Digest>,
) -> Result<Transaction, crate::wallet::Unable> {
	let (digest, receipt) = purse(wallet).finishing(slate, to)?;
	let payer = receipt.answered(&signing_key(wallet), &digest);
	let payer = payer.ok_or(crate::wallet::Unable::Receipt)?;
	purse(wallet).finish_signed(slate, to, (digest, payer))
}

pub(crate) fn purse(wallet: &Purse) -> MutexGuard<'_, Wallet> {
	wallet.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What gives a transaction to the node, as one that is put in its
/// directory is given: taken into the pool if it would hold, and told
/// of to the peers.
pub(crate) type Submit =
	Arc<dyn Fn(Transaction) -> Result<Digest, Unwanted> + Send + std::marker::Sync>;

/// The file, in the directory of the data, that the wallet is kept
/// in.
pub const WALLET_FILE: &str = "wallet";

/// Who makes and checks the proofs of the chain ([`Prover`]), made
/// when it is first wanted, which is as the node starts
/// ([`Proofs::ready`]). The names of its programs are built into the
/// node ([`Setup::built_in`]), for the work that the chain goes by: so
/// nothing of them is made, and nothing kept beside the store. A
/// chain of other work, as a test's is, has them made: which a node
/// that is started does not wait for.
struct Later {
	work: Params,
	/// Where it is told of how the prover was made.
	log: Mutex<Option<MainLog>>,
	made: OnceLock<Prover>,
	/// Whether it was told already that the names that are built in
	/// are not this build's: and that a block's proof is of a program
	/// that this node has no name for.
	misnamed: AtomicBool,
	unknown: AtomicBool,
}

impl Later {
	fn new(work: Params, log: Option<MainLog>) -> Self {
		Self {
			work,
			log: Mutex::new(log),
			made: OnceLock::new(),
			misnamed: AtomicBool::new(false),
			unknown: AtomicBool::new(false),
		}
	}

	fn log(&self, told: &str) {
		let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
		if let Some(log) = log.as_mut() {
			log.log(told);
		}
	}

	fn prover(&self) -> &Prover {
		self.made.get_or_init(|| {
			// The names of the chain's programs are built in, for the
			// work that the chain goes by: a prover is made from them
			// at once. For a chain of other work they are made, which
			// is long for work of any size.
			let began = Instant::now();
			let built = Setup::built_in().filter(|setup| setup.work == self.work);
			let built = built.and_then(|setup| Prover::kept(&self.work, &setup.names));
			match built {
				Some(prover) => {
					self.log("Setup built in: the names of the chain's programs");
					prover
				}
				None => {
					let prover = Prover::new(&self.work);
					self.log(&format!(
						"Setup made in {:.1} s: the names of the chain's programs, which are built \
						in for other work than this chain's",
						began.elapsed().as_secs_f64()
					));
					prover
				}
			}
		})
	}
}

impl Later {
	/// Tells, once, of a proof that did not hold for being of a
	/// program that this node has no name for: if every block's is
	/// so, the node takes none and is to be seen to.
	fn told_unknown(&self, held: bool, proof: &[u8]) {
		let unknown = !held && !proof.is_empty() && !self.prover().knows(proof);
		if unknown && !self.unknown.swap(true, Ordering::Relaxed) {
			self.log(
				"A block's proof is of a program that this node has no name for: the block is \
				not taken. If no block is taken, either the names that are built in are not \
				this build's (scripts/setup.sh), or the peers run another build",
			);
		}
	}
}

impl Proofs for Later {
	fn make(
		&self,
		outputs: &Outputs,
		names: &Names,
		before: &Header,
		body: &[Transaction],
		was: Option<&[u8]>,
	) -> Option<Vec<u8>> {
		let proven = self.prover().proven(outputs, names, before, body, was);
		// Names that were made for other circuits than this build's:
		// nothing is proven until they are made again. Told of once.
		if proven == Err(Unproven::Named) && !self.misnamed.swap(true, Ordering::Relaxed) {
			self.log(
				"The names of the chain's programs that are built in are not this build's: no \
				block can be proven. They are to be made again (scripts/setup.sh), and the node \
				built again",
			);
		}
		proven.ok()
	}

	fn room(
		&self,
		outputs: &Outputs,
		names: &Names,
		before: &Header,
		pooled: &[Transaction],
		last: Option<&Transaction>,
		most: usize,
	) -> Option<usize> {
		self.prover()
			.room(outputs, names, before, pooled, last, most)
	}

	fn plan(
		&self,
		outputs: &Outputs,
		names: &Names,
		before: &Header,
		body: &[Transaction],
	) -> Option<Vec<usize>> {
		self.prover().plan(outputs, names, before, body)
	}

	fn check(
		&self,
		outputs: &Outputs,
		before: &Header,
		header: &Header,
		body: &Body,
		proof: &[u8],
	) -> bool {
		let held = self.prover().check(outputs, before, header, body, proof);
		self.told_unknown(held, proof);
		held
	}

	fn apart(&self) -> bool {
		true
	}

	fn verify(&self, header: &Header, proof: &[u8]) -> Option<bool> {
		let held = Proofs::verify(self.prover(), header, proof)?;
		self.told_unknown(held, proof);
		Some(held)
	}

	fn ready(&self) {
		self.prover();
	}
}

/// The chain, with no other thread at it meanwhile. What a thread died
/// with the lock of is as it was left.
pub(crate) fn chained(shared: &Shared) -> MutexGuard<'_, Chained> {
	shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The node as a whole: what is started with a configuration and runs by it.
pub struct Server {
	/// When the node was started: and how long of the time since,
	/// in milliseconds, it waited on what was typed at the terminal,
	/// which is no part of how long it took to start.
	started: Instant,
	typed: AtomicU64,
	config: NodeConfig,
	/// The directory a log goes in when the configuration gives it no path.
	logs_path: PathBuf,
	/// The directory that what the node keeps goes in.
	data_path: PathBuf,
	/// The main log, once the server is started. The threads of the server
	/// share it, each by a logger of its own.
	main_log: Option<MainLog>,
	/// The network that the node is of, if it is another than the
	/// configuration says: a test's own. And who makes and checks the
	/// proofs of its blocks, likewise.
	network: Option<Network>,
	proofs: Option<Arc<dyn Proofs>>,
	/// The chain, once the server runs: with the peers, and where
	/// what is to be put in the store is sent.
	chain: OnceLock<Shared>,
	peers: OnceLock<Arc<Peers>>,
	updates: OnceLock<Updates>,
	/// Whether the node was told to stop, at its prompt.
	quit: Arc<AtomicBool>,
	/// Whether someone is at the prompt, to be told of what comes of
	/// the wallet as it comes ([`Listener::tell`]).
	aloud: Arc<AtomicBool>,
	/// Whether the wallet's password and phrase may be asked for at the
	/// terminal, if there is one: as the node is started
	/// ([`Server::start`]), and not by whoever opens it otherwise.
	asking: bool,
	/// The wallet, once the server runs: none, for a node that has
	/// none. And what gives a transaction to the node.
	wallet: OnceLock<Option<Purse>>,
	submit: OnceLock<Submit>,
	/// What wakes the thread that keeps the time.
	timer: OnceLock<Arc<Timer>>,
}

/// The main log, as the server writes to it. What the node tells of
/// itself as it runs goes to the file of the log alone. What it writes as
/// it starts, and what it logs of each datagram where `debug` is set,
/// goes to the standard error as well.
///
/// A line that cannot be written to the file is no error of the node,
/// which goes on: it is told of on the standard error, once, and so is
/// the log being written again.
struct MainLog {
	log: Logger,
	path: PathBuf,
	/// Whether the last line could not be written, by any of the loggers
	/// that share the log.
	failing: Arc<AtomicBool>,
}

impl MainLog {
	fn new(config: Config) -> Self {
		Self {
			path: config.path.clone(),
			log: Logger::new(config),
			failing: Arc::new(AtomicBool::new(false)),
		}
	}

	/// Another logger to the same file, for another thread.
	fn share(&self) -> Result<Self, Error> {
		Ok(Self {
			log: self.log.share()?,
			path: self.path.clone(),
			failing: Arc::clone(&self.failing),
		})
	}

	/// Writes `msg` to the log, with the time.
	fn log(&mut self, msg: &str) {
		let written = self.log.log(msg);
		self.told(written);
	}

	/// Writes `msg` to the log, as it is.
	fn log_no_header(&mut self, msg: &str) {
		let written = self.log.log_no_header(msg);
		self.told(written);
	}

	/// Writes `msg` to the log and to the standard error, as it is.
	fn log_all_no_header(&mut self, msg: &str) {
		let written = self.log.log_all_no_header(msg);
		self.told(written);
	}

	/// Writes `msg` to the log and to the standard error, with the time.
	fn log_all(&mut self, msg: &str) {
		let written = self.log.log_all(msg);
		self.told(written);
	}

	/// Tells in the log and on the standard error of `what` could not be
	/// done, and that `err` is why, and gives the error back. It is for
	/// what stops the node: the error says what kind of thing went wrong,
	/// and it is here, where it is handled, that it is known what with.
	fn failed(&mut self, what: &str, err: Error) -> Error {
		self.log_all(&format!("{}: {}", what, err));
		err
	}

	/// Tells on the standard error of a line that could not be written,
	/// if the one before it could, and of one that could, if the one
	/// before it could not.
	fn told(&self, written: Result<(), Error>) {
		let path = self.path.display();
		// A log that could not be put aside, the line being written all
		// the same, is told of as that, and is one that was written.
		let written = logger::not_rotated(written).map(|not_rotated| {
			if let Some(why) = not_rotated {
				let told = format!("tabminer: cannot rotate the main log '{}': {}", path, why);
				logger::to_stderr(&format!("{}\n", told));
			}
		});
		let told = match written {
			Err(err) if !self.failing.swap(true, Ordering::Relaxed) => {
				format!("tabminer: cannot write to the main log '{}': {}", path, err)
			}
			Ok(()) if self.failing.swap(false, Ordering::Relaxed) => {
				format!("tabminer: the main log '{}' is written again", path)
			}
			_ => return,
		};
		// And if that cannot be written either, there is no more to do.
		logger::to_stderr(&format!("{}\n", told));
	}
}

/// What a server that is open has to run with.
struct Opened {
	/// The UDP socket that the node listens on and sends from.
	listener: UdpSocket,
	/// The store, and the state beside it.
	store: Store,
	kept: Kept<FileBackend>,
	/// The peers: none yet, but the addresses that are to be tried, which
	/// are those the node is told of and those of the peers that the
	/// store has from the last time it ran.
	peers: Peers,
	/// The chain, as the store has it.
	chain: Chain,
	/// The wallet, as its file has it: none, for a node that has none.
	wallet: Option<Wallet>,
}

/// What a server that runs gives back: where what a thread stopped with
/// is received, as they do not stop but on an error, and the peers.
type Running = (Receiver<Result<(), Error>>, Arc<Peers>);

/// Starts a thread called `name` to do `work`. What the work ends with
/// is sent on `stopped`, as the node stops when a thread of it does. So
/// is it if the work does not end but comes to a stop at what should
/// never be, which is a fault in the program, or a store that is not as
/// the program left it: the node does not go on without the thread, as
/// if nothing were wrong. That is told of in `log` first.
fn start(
	name: &str,
	stopped: &Sender<Result<(), Error>>,
	log: MainLog,
	work: impl FnOnce() -> Result<(), Error> + Send + 'static,
) -> Result<(), Error> {
	spawned(name, stopped, log, work, true)
}

/// The same, of a thread that runs until the node is to stop
/// ([`Listener::quit`]): which tells `stopped` of nothing when it then
/// ends, but if it failed. That the node has stopped is told by the
/// thread that writes, once what the store is to have, it has: and a
/// node is not to be taken to have stopped before that, as another
/// ends.
fn start_until_quit(
	name: &str,
	stopped: &Sender<Result<(), Error>>,
	log: MainLog,
	work: impl FnOnce() -> Result<(), Error> + Send + 'static,
) -> Result<(), Error> {
	spawned(name, stopped, log, work, false)
}

fn spawned(
	name: &str,
	stopped: &Sender<Result<(), Error>>,
	mut log: MainLog,
	work: impl FnOnce() -> Result<(), Error> + Send + 'static,
	tells_end: bool,
) -> Result<(), Error> {
	let stopped = stopped.clone();
	let thread = String::from(name);
	thread::Builder::new().name(thread.clone()).spawn(move || {
		let ended = match panic::catch_unwind(AssertUnwindSafe(work)) {
			Ok(ended) => ended,
			Err(_) => {
				let err = Error::new(Code::Fault);
				let what = format!("The thread '{}' stopped", thread);
				Err(log.failed(&what, err))
			}
		};
		if tells_end || ended.is_err() {
			let _ = stopped.send(ended);
		}
	})?;
	Ok(())
}

/// What wakes the thread that keeps the time before the time that it
/// sleeps until ([`Listener::keep_time`]): told by a thread that took a
/// datagram, as what is asked of the peers may be to be looked at
/// sooner for it, and by one that has a part for a peer wait its turn
/// to be sent. So that thread sleeps until there is something for it
/// to do, however long that is, and does not wake every so often to
/// look.
#[derive(Default)]
pub(crate) struct Timer {
	/// Whether what is asked of the peers may have changed, and whether
	/// a part waits that did not, since the thread last looked.
	told: Mutex<(bool, bool)>,
	wake: Condvar,
	/// Whether the thread is to be told when what is asked of the peers
	/// may have changed: it is told once, and no more until it has
	/// looked again.
	listening: AtomicBool,
	/// Whether what is done every second is to be done now, and not when
	/// the second is over: the wallet has begun something that is waited
	/// for at the prompt.
	hurried: AtomicBool,
}

impl Timer {
	/// What is done every second is to be done now.
	pub(crate) fn hurry(&self) {
		self.hurried.store(true, Ordering::Relaxed);
		self.told().0 = true;
		self.wake.notify_one();
	}

	fn told(&self) -> MutexGuard<'_, (bool, bool)> {
		self.told.lock().unwrap_or_else(PoisonError::into_inner)
	}

	/// What is asked of the peers may have changed.
	fn asked(&self) {
		if self.listening.swap(false, Ordering::Relaxed) {
			self.told().0 = true;
			self.wake.notify_one();
		}
	}

	/// A part waits its turn to be sent.
	fn waits(&self) {
		self.told().1 = true;
		self.wake.notify_one();
	}

	/// Sleeps until `until`, or until it is told of something: what it
	/// was told of since it last slept, whether what is asked of the
	/// peers may have changed, and whether a part waits.
	fn sleep(&self, until: Instant) -> (bool, bool) {
		let mut told = self.told();
		while *told == (false, false) {
			let left = until.saturating_duration_since(Instant::now());
			if left.is_zero() {
				break;
			}
			let woken = self.wake.wait_timeout(told, left);
			told = woken.unwrap_or_else(PoisonError::into_inner).0;
		}
		std::mem::take(&mut *told)
	}
}

/// How long a seed that cannot be looked up is waited for before it is
/// looked up again; and how long one that was is waited for before it
/// is looked up again all the same, as where it is may change.
const SEED_AGAIN: Duration = Duration::from_secs(60);
const SEED_REFRESH: Duration = Duration::from_secs(300);

/// The IPv4 addresses that `name`, a name or an address with a port,
/// is: or why there are none.
fn resolved(name: &str) -> Result<Vec<SocketAddr>, String> {
	let addrs = name.to_socket_addrs().map_err(|err| err.to_string())?;
	let mut v4: Vec<SocketAddr> = addrs.filter(SocketAddr::is_ipv4).collect();
	v4.dedup();
	match v4.is_empty() {
		true => Err(String::from("it has no IPv4 address")),
		false => Ok(v4),
	}
}

/// Looks up the seeds `names`, and has `peers` try what each is, as it
/// does the peers of the configuration, and the chain `shared` note it
/// as where wallets are reached ([`Chained::seeds`]): telling `log` of
/// each. One that cannot be looked up is looked up again every minute,
/// and told of the first time only; and each is looked up again every
/// five minutes, however it went, and what it is now tried as well: so
/// a node that finds no seed at first, or finds them all gone, goes on
/// looking for as long as it runs. It sleeps until the next is to be
/// looked up, and ends when the node does: which `ended` tells it, there
/// being none to send on it any longer.
fn look_up(
	names: Vec<String>,
	(peers, shared): (&Arc<Peers>, &Shared),
	log: &mut MainLog,
	ended: Receiver<()>,
) {
	let mut failed = HashSet::new();
	let mut found: HashMap<usize, Vec<SocketAddr>> = HashMap::new();
	let (mut again, mut refresh) = (Instant::now(), Instant::now());
	loop {
		let now = Instant::now();
		let all = now >= refresh;
		if all {
			refresh = now + SEED_REFRESH;
		}
		if all || now >= again {
			again = now + SEED_AGAIN;
			for (place, name) in names.iter().enumerate() {
				if found.contains_key(&place) && !all {
					continue;
				}
				match resolved(name) {
					Ok(addrs) => {
						if found.get(&place) == Some(&addrs) {
							continue;
						}
						peers.seed(&addrs);
						if let Some(seed) = chained(shared).seeds.get_mut(place) {
							*seed = addrs.first().copied();
						}
						let at: Vec<String> = addrs.iter().map(SocketAddr::to_string).collect();
						log.log(&format!("Seed {} is at {}", name, at.join(", ")));
						found.insert(place, addrs);
					}
					Err(why) => {
						if !found.contains_key(&place) && failed.insert(place) {
							let told = format!(
								"Seed {} cannot be looked up, and is looked up again every minute: {}",
								name, why
							);
							log.log(&told);
						}
					}
				}
			}
		}
		// (Until one that could not be looked up is to be again: or,
		// when all were, until all are.)
		let next = match found.len() == names.len() {
			true => refresh,
			false => again.min(refresh),
		};
		let left = next.saturating_duration_since(Instant::now());
		if ended.recv_timeout(left) != Err(mpsc::RecvTimeoutError::Timeout) {
			return;
		}
	}
}

/// What is told of how far a node that is behind has come
/// ([`sync::Progress`]): a line for each of what it is waiting on.
/// What is told of the taking of the headers, the state or the blocks
/// begun or ended ([`sync::Phase`]): a line, with how long it took.
fn phase_line(phase: &sync::Phase) -> String {
	let commas = |count: u32| display::commas(u64::from(count));
	let name = |taking: &sync::Taking| match taking {
		sync::Taking::Headers => "Header",
		sync::Taking::State => "State",
		sync::Taking::Blocks => "Block",
	};
	match phase {
		sync::Phase::Begun(sync::Taking::State, _, height) => {
			format!("State sync started: as of block {}", commas(*height))
		}
		sync::Phase::Begun(taking, from, to) => format!(
			"{} sync started: from block {} to {}",
			name(taking),
			commas(*from),
			commas(*to)
		),
		sync::Phase::Ended {
			taking,
			from,
			to,
			took,
			whole,
		} => {
			let secs = *took as f64 / 1000.0;
			let of = match taking {
				sync::Taking::State => format!("as of block {}", commas(*to)),
				sync::Taking::Headers => format!("{} headers", commas(to.saturating_sub(*from))),
				sync::Taking::Blocks => format!("{} blocks", commas(to.saturating_sub(*from))),
			};
			match whole {
				true => format!("{} sync complete: {}, in {:.1} s", name(taking), of, secs),
				false => format!(
					"{} sync stopped short: {}, after {:.1} s",
					name(taking),
					of,
					secs
				),
			}
		}
	}
}

fn progress_lines(progress: &sync::Progress) -> Vec<String> {
	let commas = |count: u32| display::commas(u64::from(count));
	let mut lines = Vec::new();
	if let Some((taken, told)) = progress.headers {
		lines.push(format!(
			"Syncing headers: {} of {}",
			commas(taken),
			commas(told)
		));
	}
	match progress.state {
		Some((_, 0, height)) => lines.push(format!(
			"Syncing state: as of block {}, asked for",
			commas(height)
		)),
		Some((come, pieces, height)) => lines.push(format!(
			"Syncing state: as of block {}, {} of {} pieces",
			commas(height),
			display::commas(come as u64),
			display::commas(pieces as u64)
		)),
		None => {}
	}
	if let Some((height, best)) = progress.blocks {
		lines.push(format!(
			"Syncing blocks: at {} of {}",
			commas(height),
			commas(best)
		));
	}
	lines
}

/// How many slates that come to the wallet are answered in a minute, at
/// the most: the rest are not, and whoever sent one sends it again.
pub(crate) const ASKED_A_MINUTE: usize = 30;

/// Why a payment asked of the wallet is not answered, before the wallet
/// is asked: it is of no invoice of the wallet's, where only invoices
/// are answered; or more than so many came in the last minute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Turned {
	Uninvoiced,
	Many(usize),
	/// Of an invoice, which the wallet would refuse: of another payer,
	/// of another amount, or of one that is paid, given up or run out.
	Refused,
}

/// Whether a payment asked of the wallet at `now` (in milliseconds) is
/// answered, of `invoiced` (what it is to an invoice of the wallet's, if
/// it is of one: [`Wallet::invoicing`]), where those of none are answered
/// (`auto`) at `most` a minute, and `of_late` are when those of the last
/// minute were. One of an invoice that is open, and as it asks, is
/// answered, whatever came; and is not counted, none being able to send
/// one but whom the invoice was given to, and it being answered once.
/// Any other of an invoice's number is counted, as one of none is, so
/// many a minute: one answered again as it was, of the payer that it was
/// answered for, which is a signature each time; and one that is to be
/// refused, of another payer or another amount, which is a line told
/// each time; for whoever was given the invoice, or paid it, may send
/// as many as they would.
fn answers(
	of_late: &mut VecDeque<u64>,
	(most, auto): (usize, bool),
	invoiced: Option<wallet::Invoicing>,
	now: u64,
) -> Result<(), Turned> {
	match invoiced {
		Some(wallet::Invoicing::Open) => return Ok(()),
		Some(wallet::Invoicing::Refused) => return Err(Turned::Refused),
		None if !auto => return Err(Turned::Uninvoiced),
		_ => {}
	}
	while of_late
		.front()
		.is_some_and(|at| now.saturating_sub(*at) >= 60_000)
	{
		of_late.pop_front();
	}
	if of_late.len() >= most {
		return Err(Turned::Many(most));
	}
	of_late.push_back(now);
	Ok(())
}

/// Of the payments asked of the wallet that were not answered
/// ([`Turned`]): when each of those told of in the main log in the last
/// minute was, and how many were not told of since one last was. Each
/// is a line, and whoever knows the wallet's id may seal to it as many
/// as they like: so no more are told of in a minute than are answered
/// ([`ASKED_A_MINUTE`]), and the next that is told says how many were
/// not.
#[derive(Debug, Default)]
pub(crate) struct Untold {
	told: VecDeque<u64>,
	since: u64,
}

impl Untold {
	/// Whether one more that was not answered, at `now` (in
	/// milliseconds), is told of: and if it is, how many were not since
	/// one last was.
	fn tell(&mut self, now: u64) -> Option<u64> {
		while self
			.told
			.front()
			.is_some_and(|at| now.saturating_sub(*at) >= 60_000)
		{
			self.told.pop_front();
		}
		if self.told.len() >= ASKED_A_MINUTE {
			self.since = self.since.saturating_add(1);
			return None;
		}
		self.told.push_back(now);
		Some(std::mem::take(&mut self.since))
	}
}

/// In how long a node makes no more views of the state as it was after
/// a block than it keeps ([`sync::VIEWS`]): each is long to make, of a
/// state of many outputs, and is made for whoever asks.
const VIEWS_EVERY: Duration = Duration::from_secs(8);
/// How long after a view was last given to any that asked, or begun to
/// be made, it is in use: and is not put out for another to be kept.
const VIEW_USED: Duration = Duration::from_secs(16);

/// How many blocks there are, about the sync point under the chain's
/// last block as a node begins from it by default
/// ([`crate::config::DEFAULT_SYNC_POINT`]), that a view is made of for any
/// that asks: one block above it, as the node that asks may not have
/// the last block yet, and two below, as the chain may have gone on
/// since it chose. ([`common_view`].) As many of them are kept, apart from
/// those made for networks: neither is put out for the other.
const COMMON_VIEWS: u32 = 4;

/// Whether a view of the state after the block at `height` is one that
/// nodes that begin from a proof ask for, the chain's last block being
/// at `tip`: one of the [`COMMON_VIEWS`] about the sync point. Such a
/// view is the same for all that ask, and all of them read the one:
/// so it is not one host's or one network's, and is made for any.
fn common_view(height: u32, tip: u32) -> bool {
	let point = tip.saturating_sub(crate::config::DEFAULT_SYNC_POINT as u32);
	height <= point + 1 && point < height + COMMON_VIEWS - 1
}

/// A view of the state as it was after a block ([`Updates::past`]).
struct View {
	/// The block.
	block: Digest,
	/// The view: or nothing yet, while it is being made.
	past: Option<Then>,
	/// The network of the host that it was made for ([`network_of`]):
	/// none, if it is a common one ([`common_view`]), which is made for
	/// all.
	network: Option<SocketAddr>,
	/// When it was last given to any that asked, or begun to be made.
	used: Instant,
}

impl View {
	/// Whether it is in use: being made, or given of late.
	fn in_use(&self) -> bool {
		self.past.is_none() || self.used.elapsed() < VIEW_USED
	}
}

/// What network `addr` is in, as a view is made for one ([`View`]): the
/// 16 bits that it begins with, of whatever network, as an address costs
/// something to have and those of many networks cost more. Of the
/// machine itself, where every node is at one address, the address and
/// its port, as a host is ([`serve::host`]).
fn network_of(addr: &SocketAddr) -> SocketAddr {
	match addr.ip() {
		IpAddr::V4(ip) if !ip.is_loopback() => {
			let [a, b, _, _] = ip.octets();
			SocketAddr::from(([a, b, 0, 0], 0))
		}
		_ => serve::host(addr),
	}
}

/// The tag that the headers a peer is sent wait their turn under
/// ([`crate::serve`]): no asking's, which are numbers that the peers
/// make up.
const HEADERS_TAG: u64 = u64::MAX;

/// How many of the parts that peers asked for are sent at once, their
/// turn having come, before the thread that sends them looks to what
/// else it does.
const SERVED_AT_ONCE: usize = 64;

/// What a thread that listens asks the thread that writes to put in the
/// store.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Update {
	/// An address that was of a peer, and is to be taken out of the
	/// store.
	Forget(SocketAddr),
	/// A peer that has shown itself to be at its address.
	Peer(SocketAddr, Peer),
	/// The anchors of the node, to take the place of those in the store.
	Anchors(Vec<SocketAddr>),
}

/// What an update is of: of all that is asked for the same thing, only
/// the last waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Of {
	Anchors,
	Addr(SocketAddr),
}

impl Update {
	/// What it is of: an address, or the anchors.
	fn of(&self) -> Of {
		match self {
			Update::Forget(addr) | Update::Peer(addr, _) => Of::Addr(*addr),
			Update::Anchors(_) => Of::Anchors,
		}
	}
}

/// What waits to be put in the store of the peers: for each address,
/// the last thing that was asked for it, which is all that there is to
/// put, as what is put for an address is all that the store has of it.
/// So however long the thread that writes is kept waiting by the disk,
/// no more waits than there are addresses, and of those no more than a
/// set number: what is asked for another address when as many wait is
/// not put in the store, and is counted. That is no great loss, as the
/// store has the peers only so that they are known of when the node
/// next starts.
///
/// This is for the peers alone. It would not do for what must be put in
/// the store in the order it came, or all together, or without fail.
struct Pending {
	waiting: Mutex<Waiting>,
	/// Told of when there is something to write, and when there is no
	/// longer anything that sends.
	wake: Condvar,
	/// The most addresses that wait at once.
	most: usize,
}

impl Waiting {
	/// Whether a state as it was after a block is to be made now for the
	/// host of `from`: if so, it is counted. A common one ([`common_view`])
	/// is made though as many as may be have been made in the while, and
	/// is not counted among them: it is one of a few, which have room of
	/// their own ([`Waiting::common_room`]), and is made once for all that
	/// ask. So whoever asks for the common ones uses up nothing of what
	/// may be made for the rest.
	fn may_make(&mut self, from: &SocketAddr, common: bool) -> bool {
		let host = serve::host(from);
		let made = match self.made {
			Some((since, made)) if since.elapsed() < VIEWS_EVERY => made,
			_ => {
				self.made = Some((Instant::now(), 0));
				0
			}
		};
		self.made_for
			.retain(|_, since| since.elapsed() < VIEWS_EVERY);
		if (made >= sync::VIEWS && !common) || self.made_for.contains_key(&host) {
			return false;
		}
		if let Some((_, made)) = self.made.as_mut().filter(|_| !common) {
			*made += 1;
		}
		self.made_for.insert(host, Instant::now());
		true
	}

	/// That one that was to be made for the host of `from` was not, there
	/// being none to be had, or no room: it is not counted. (`common` as
	/// it was asked.)
	fn not_made(&mut self, from: &SocketAddr, common: bool) {
		if let Some((_, made)) = self.made.as_mut().filter(|_| !common) {
			*made = made.saturating_sub(1);
		}
		self.made_for.remove(&serve::host(from));
	}

	/// Whether there is room for a common view ([`common_view`]) to be
	/// made. The common ones have room of their own, of as many as there
	/// are common blocks ([`COMMON_VIEWS`]), and none is put out for one
	/// of a network, nor one of a network for them. Where as many are
	/// kept, or are being made, the one that it is longest since any used
	/// is put out, if it is not in use, and there is room then; else
	/// there is none. There are no more common blocks than that but where
	/// the chain has gone on since the state was written, and the one
	/// asked for is had once another is done with: so one that is made is
	/// kept, and not made again for whoever asks next.
	fn common_room(&mut self) -> bool {
		let commons = self.pasts.iter().filter(|view| view.network.is_none());
		if commons.count() < COMMON_VIEWS as usize {
			return true;
		}
		let idle = |view: &View| view.network.is_none() && !view.in_use();
		let idle = self.pasts.iter().enumerate().filter(|(_, view)| idle(view));
		let idle = idle.min_by_key(|(_, view)| view.used).map(|(at, _)| at);
		idle.map(|at| drop(self.pasts.swap_remove(at))).is_some()
	}
}

#[derive(Default)]
struct Waiting {
	by_addr: BTreeMap<Of, Update>,
	/// How many were not taken, there being no room, since that was last
	/// told of.
	dropped: u64,
	/// How many there are that send: and whether no more is to be
	/// sent though there are some, the node being told to stop.
	senders: usize,
	closed: bool,
	/// What is to be kept of the chain, in the order that it came: of
	/// which nothing is left out, and nothing waits for its time.
	kept: Vec<Keep>,
	/// The store and the state as they were last written, if they have
	/// been since this was last asked: with the number of the last
	/// change to the state that it has. Whoever has the chain sets it
	/// over this, and lets go of what it had in mind that they now
	/// have.
	stored: Option<Written>,
	/// The store as it was last written, if it has been since this was
	/// last asked, with nothing of the chain's: the chain reads the
	/// store by this from then on, and what it read it by is let go
	/// ([`Chain::reread`]).
	restored: Option<Arc<Stored>>,
	/// The store and the state as they were last written.
	written: Option<(Arc<Stored>, Arc<Snapshot<FileBackend>>)>,
	/// A state that came whole, to be begun from, if one has; and how
	/// many of the asks of a state that comes have been done
	/// ([`Kept::coming`]).
	coming: Option<(Option<sync::Coming>, u64)>,
	/// The state as it was after each of the blocks that were last
	/// asked about, made of the state as it was last written: and let go
	/// when it is written again, so that no state is held for long. (One
	/// is long to make: one thread makes it, and another that is asked
	/// meanwhile gives no answer, to be asked again.) No more of networks
	/// are kept than [`sync::VIEWS`], but for those being made; and apart
	/// from those, no more common ones than [`COMMON_VIEWS`], made or
	/// being made ([`Waiting::common_room`]).
	pasts: Vec<View>,
	/// Since when those were made that were made of late, and how many:
	/// no more are made in a while than are kept ([`VIEWS_EVERY`]). And
	/// when each host that had one made last had: one in that while.
	made: Option<(Instant, usize)>,
	made_for: HashMap<SocketAddr, Instant>,
}

/// The store and the state as they were written, and the number of the
/// last change to the state that they have.
type Written = (Arc<Stored>, Arc<Snapshot<FileBackend>>, u64);

impl Pending {
	fn waiting(&self) -> MutexGuard<'_, Waiting> {
		// What a thread died with the lock of is as it was left.
		self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
	}
}

/// Where the threads that listen send what is to be put in the store.
/// Each has one of its own, made with `clone`. Nothing waits for the
/// disk here, nor for the thread that writes.
struct Updates(Arc<Pending>);

/// Where the thread that writes takes what is to be put in the store.
struct Queue(Arc<Pending>);

/// A way for what is to be put in the store to be sent to the thread
/// that writes, on which no more than `most` addresses wait.
fn updates(most: usize) -> (Updates, Queue) {
	let pending = Arc::new(Pending {
		waiting: Mutex::new(Waiting {
			senders: 1,
			..Waiting::default()
		}),
		wake: Condvar::new(),
		most,
	});
	(Updates(Arc::clone(&pending)), Queue(pending))
}

impl Updates {
	/// Asks for `update` to be put in the store. It takes the place of
	/// what waits for the same address, if anything does.
	fn send(&self, update: Update) {
		let mut waiting = self.0.waiting();
		let of = update.of();
		if waiting.by_addr.len() >= self.0.most && !waiting.by_addr.contains_key(&of) {
			waiting.dropped += 1;
		} else {
			waiting.by_addr.insert(of, update);
		}
		drop(waiting);
		self.0.wake.notify_one();
	}
}

impl Updates {
	/// Asks for `keep` to be done to what the store has of the chain:
	/// after all that was asked before it, and without fail.
	fn keep(&self, keep: Keep) {
		self.0.waiting().kept.push(keep);
		self.0.wake.notify_one();
	}

	/// The store and the state as they were last written, if they have
	/// been since this was last asked: with the number of the last
	/// change to the state that they have.
	fn stored(&self) -> Option<Written> {
		self.0.waiting().stored.take()
	}

	/// The store as it was last written, if it has been written since
	/// this was last asked with nothing of the chain's.
	fn restored(&self) -> Option<Arc<Stored>> {
		self.0.waiting().restored.take()
	}

	/// The store and the state as they were last written, if they have
	/// been.
	#[cfg(test)]
	fn written(&self) -> Option<(Arc<Stored>, Arc<Snapshot<FileBackend>>)> {
		self.0.waiting().written.clone()
	}

	/// A state that came whole, if one has, and how many of the asks of
	/// a state that comes have been done: as they were last written.
	fn coming(&self) -> Option<(Option<sync::Coming>, u64)> {
		self.0.waiting().coming.clone()
	}

	/// The state as it was after the block `block`, made of the state as
	/// it was last written: as it was made for whoever asked last, or as
	/// `make` makes it, which is then kept until the state is written
	/// again. None, too, while another thread is making it. `from` is
	/// the peer that asks: a host has one made in a while at the most.
	/// The block is one that nodes that begin from a proof ask of, if
	/// `common` is set ([`common_view`]).
	fn past(
		&self,
		block: &Digest,
		from: &SocketAddr,
		common: bool,
		make: impl FnOnce(&Arc<Snapshot<FileBackend>>) -> Option<Past<FileBackend>>,
	) -> Option<Then> {
		let network = (!common).then(|| network_of(from));
		let state = {
			let mut waiting = self.0.waiting();
			if let Some(view) = waiting.pasts.iter_mut().find(|view| view.block == *block) {
				// Kept: or being made by another thread, with nothing
				// to give yet. Either way, in use.
				view.used = Instant::now();
				return view.past.clone();
			}
			let (_, state) = waiting.written.clone()?;
			// (Nor is one made for a network that one is in use for: so
			// that whoever has the addresses of one network has no more
			// of them kept, nor made, than one, however many its hosts.
			// But a common one is made for any: it is no network's, and
			// one host of a network that keeps one of its own in use
			// keeps no other node of that network from beginning.)
			let ours = |view: &View| network.is_some() && view.network == network && view.in_use();
			if waiting.pasts.iter().any(ours) {
				return None;
			}
			// (No more of them in a while than are kept: a peer that
			// asks about one block after another, each a datagram, has
			// the node make one for each no oftener. What is not made is
			// not answered, and is asked for again. Nor more than one for
			// a host: so that one does not have them all made for it, and
			// none for a node that begins from a proof.)
			if !waiting.may_make(from, common) {
				return None;
			}
			if common && !waiting.common_room() {
				waiting.not_made(from, common);
				return None;
			}
			waiting.pasts.push(View {
				block: *block,
				past: None,
				network,
				used: Instant::now(),
			});
			state
		};
		// Made with nothing held.
		let past = make(&state).map(Arc::new);
		let mut waiting = self.0.waiting();
		let pasts = &mut waiting.pasts;
		match (&past, pasts.iter().position(|view| view.block == *block)) {
			(Some(past), Some(at)) => {
				pasts[at].past = Some(Arc::clone(past));
				// With more of networks than are kept, the one that it
				// is longest since any used is put out, of those of
				// networks that are not in use: so a node that begins
				// from a proof, and reads its view the while, keeps it,
				// however many hosts have one made. If all are in use, it
				// is this one that is not kept, though it is given to the
				// one that asked. (Not one that is being made: that work
				// is another's. Nor a common one, which has room of its
				// own, and is kept once made: [`Waiting::common_room`].)
				let networks = pasts.iter().filter(|view| view.network.is_some());
				if !common && networks.count() > sync::VIEWS {
					let idle = |view: &View| view.network.is_some() && !view.in_use();
					let idle = pasts.iter().enumerate().filter(|(_, view)| idle(view));
					let idle = idle.min_by_key(|(_, view)| view.used).map(|(at, _)| at);
					drop(pasts.swap_remove(idle.unwrap_or(at)));
				}
			}
			// Written again since: what was made is of a state that is
			// let go, and is not kept.
			(Some(_), None) => {}
			// There is none to be had: it is being made no longer.
			(None, Some(at)) => drop(pasts.swap_remove(at)),
			(None, None) => {}
		}
		// (One that there was none of is not counted: it is little work
		// to find that.)
		if past.is_none() {
			waiting.not_made(from, common);
		}
		past
	}

	/// Has the thread that writes put in the store what waits now, and
	/// then stop, as it does when nothing sends any more: for a node
	/// that is told to stop. What is sent after may not be written.
	fn close(&self) {
		self.0.waiting().closed = true;
		self.0.wake.notify_one();
	}
}

impl Clone for Updates {
	fn clone(&self) -> Self {
		self.0.waiting().senders += 1;
		Updates(Arc::clone(&self.0))
	}
}

impl Drop for Updates {
	fn drop(&mut self) {
		self.0.waiting().senders -= 1;
		self.0.wake.notify_one();
	}
}

impl Queue {
	/// Waits until there is something to put in the store and it is no
	/// earlier than `from`, and takes all that waits then: what is asked
	/// for each address, and how many were not taken for want of room.
	/// When there is no longer anything that sends, it does not wait for
	/// the time: it takes what waits at once, and when nothing does,
	/// returns nothing.
	fn take(&self, from: Instant) -> Option<(Vec<Update>, u64)> {
		let mut waiting = self.0.waiting();
		loop {
			// What is of the chain does not wait for the time.
			let chain = !waiting.kept.is_empty();
			let any = !waiting.by_addr.is_empty() || waiting.dropped > 0 || chain;
			let left = from.saturating_duration_since(Instant::now());
			let ended = waiting.senders == 0 || waiting.closed;
			if any && (left.is_zero() || ended || chain) {
				let taken = std::mem::take(&mut waiting.by_addr);
				let dropped = std::mem::take(&mut waiting.dropped);
				return Some((taken.into_values().collect(), dropped));
			}
			if ended {
				return None;
			}
			// With something to write, until it is time; with nothing,
			// until there is something.
			waiting = match any {
				true => {
					let woken = self.0.wake.wait_timeout(waiting, left);
					woken.unwrap_or_else(PoisonError::into_inner).0
				}
				false => {
					let woken = self.0.wake.wait(waiting);
					woken.unwrap_or_else(PoisonError::into_inner)
				}
			};
		}
	}

	/// What waits to be kept of the chain, in the order that it came.
	fn kept(&self) -> Vec<Keep> {
		std::mem::take(&mut self.0.waiting().kept)
	}

	/// Tells whoever has the chain of the store and the state as they
	/// are now written: with the number of the last change to the state
	/// that they have, and what has come of a state that is coming
	/// ([`Kept::coming`]). What was made of the state as it was before
	/// is let go.
	fn wrote(&self, written: Written, coming: (Option<sync::Coming>, u64)) {
		let mut waiting = self.0.waiting();
		waiting.written = Some((Arc::clone(&written.0), Arc::clone(&written.1)));
		waiting.stored = Some(written);
		waiting.restored = None;
		waiting.coming = Some(coming);
		waiting.pasts.clear();
	}

	/// Tells whoever has the chain of the store as it is now written,
	/// `stored`, where what was written was nothing of the chain's: the
	/// peers. The state is as it was, and what was made of it is kept.
	///
	/// Nothing of the chain's is new by it. It is told so that nothing
	/// goes on reading the store as an earlier commit left it: the store
	/// keeps what each commit gives up for as long as anything does, so
	/// that a node to which no block came for hours, and whose peers
	/// were written each minute, would have its store grow with each of
	/// those commits, by what the commit gave up.
	fn wrote_store(&self, stored: Arc<Stored>) {
		let mut waiting = self.0.waiting();
		if let Some(written) = &mut waiting.written {
			written.0 = Arc::clone(&stored);
		}
		match &mut waiting.stored {
			Some(written) => written.0 = stored,
			None => waiting.restored = Some(stored),
		}
	}

	/// What waits now, in the order of the addresses, without waiting
	/// for more.
	#[cfg(test)]
	fn now(&self) -> Vec<Update> {
		let taken = std::mem::take(&mut self.0.waiting().by_addr);
		taken.into_values().collect()
	}
}

/// Whether the work of `header` is done, as it is checked with no
/// table: its mix is what the work comes to, and that meets `target`.
/// A miner makes sure by it of a nonce that its table found.
fn worked(work: &Params, target: &Target, header: &Header) -> bool {
	let sure = work::work(work, header.height, &header.work(), &header.nonce);
	sure.mix == header.mix && target.met(&sure.result)
}

/// The transactions of a block of this miner's after the last of
/// `chain`, as it was copied out, so that this is done with the chain
/// let go: when `body` is what the pool gives for it, in its order:
/// and what the block pays the miner, whose key has the hash `to`,
/// with where that output lies.
///
/// Of `body`, in its order, each that leaves the proof of no more than
/// `leaves` leaves with those before it that are had, if whoever
/// proves can say: the first, whatever it leaves. Those of them that have
/// operations on names or inputs under policies come last, which the
/// first leaf of a proof has no room for. Then the miner's own transaction, which makes what a
/// block is given and what the others leave: and sweeps commitments to
/// names that are past their time, where that costs the proof nothing.
fn filled(
	chain: &Tip,
	mut body: Vec<Transaction>,
	(to, memo): ([u8; 32], [u8; MEMO]),
	leaves: usize,
) -> (Vec<Transaction>, (u64, u64)) {
	let before = Some(*chain.last());
	let reward = |body: &[Transaction], sweeps: &[u64]| {
		let given = chain::subsidy(chain.height() + 1) + pool::fees(body);
		let paid = Output {
			key: to,
			amount: given,
			memo,
		};
		let sweep = |position: &u64| Op::Sweep {
			position: *position,
		};
		let reward = Transaction {
			inputs: Vec::new(),
			outputs: vec![paid],
			operations: sweeps.iter().map(sweep).collect(),
			..Transaction::default()
		};
		(given, (given > 0).then_some(reward))
	};
	// Of those, as many as leave the proof of no more leaves than it
	// is to have: if whoever proves can say.
	let mut sweeps = Vec::new();
	if let Some((proofs, before)) = chain.proofs().zip(before.as_ref()) {
		let state = (chain.outputs(), chain.names());
		let room = |body: &[Transaction]| {
			let last = reward(body, &[]).1;
			let held = proofs.room(state.0, state.1, before, body, last.as_ref(), leaves);
			held.unwrap_or(body.len())
		};
		// One that would leave the proof of more leaves is passed over,
		// and each after it is tried in turn, with those that were had:
		// it may be of fewer. (Each of the pool holds against the chain
		// alone, and not on another.) Not only a few: those could be
		// such as are had only first, which would have the block be cut
		// short at them, and never be in one. (They are as many as the
		// block's inputs at the most, and each is tried with no more
		// than was had.)
		let held = room(&body);
		if held < body.len() {
			let tried = body.split_off(held + 1);
			body.truncate(held);
			for transaction in tried {
				body.push(transaction);
				if room(&body) < body.len() {
					body.pop();
				}
			}
		}
		let plan = |body: &[Transaction], sweeps: &[u64]| {
			let last = reward(body, sweeps).1;
			let all: Vec<Transaction> = body.iter().cloned().chain(last).collect();
			proofs.plan(state.0, state.1, before, &all)
		};
		// Those that have operations on names last, and those that
		// have inputs under policies: if the proof is of no more
		// leaves for it.
		let plain = |transaction: &&Transaction| {
			transaction.operations.is_empty() && transaction.policies.is_empty()
		};
		let named = |transaction: &&Transaction| !plain(transaction);
		let ordered: Vec<Transaction> = (body.iter().filter(plain))
			.chain(body.iter().filter(named))
			.cloned()
			.collect();
		let count = |plan: Option<Vec<usize>>| plan.map(|plan| plan.len());
		let (as_chosen, as_ordered) = (count(plan(&body, &[])), count(plan(&ordered, &[])));
		if as_chosen
			.zip(as_ordered)
			.is_some_and(|(chosen, ordered)| ordered <= chosen)
		{
			body = ordered;
		}
		// And the commitments to names that are past their time are
		// swept, in the miner's own transaction: as many as leave the
		// proof of the same leaves, so that they cost it nothing.
		// None that a transaction of the block takes out: by a sweep or
		// a reveal, or as an input, where whoever committed made the
		// commitment one to a key of theirs and an amount of nothing.
		let taken = |position: &u64| {
			body.iter()
				.any(|transaction| transaction.spends().any(|at| at == *position))
		};
		let mut found = chain.outputs().expired(chain.height() + 1, SWEEPS);
		found.retain(|position| !taken(position));
		let without = plan(&body, &[]);
		while !found.is_empty() && (without.is_none() || plan(&body, &found) != without) {
			found.truncate(found.len() / 2);
		}
		sweeps = found;
	}
	let (given, reward) = reward(&body, &sweeps);
	// Where its output lies: after every output that the others make,
	// and every commitment to a name, which is an output too.
	let commit = |operation: &&Op| matches!(operation, Op::Commit { .. });
	let made = |transaction: &Transaction| {
		let commits = transaction.operations.iter().filter(commit).count();
		transaction.outputs.len() + commits
	};
	let made: usize = body.iter().map(made).sum();
	let pays = (given, chain.outputs().next() + made as u64);
	body.extend(reward);
	(body, pays)
}

/// How many blocks before the chain's last are told of with it, at the
/// most, where the chain came on by more than a block at once.
const TOLD_MOST: u32 = 16;

/// A block before the chain's last that is to be told of: its height
/// and id, where it is to be had from, what the names had where it put
/// records, and the next position after it.
type Earlier = (u32, Digest, Held, Named, u64);

/// What is told of the inputs under policies and of the operations
/// on names of the chain's last block: a line for each. A commit is told of with where its output lies,
/// which whoever reveals the name is to say.
fn names_lines(body: &Body, next: u64, before: &Named) -> Vec<String> {
	// Where the block's first output lies: it made each of those that
	// it has, a commitment among them.
	let first = next.saturating_sub(body.made.len() as u64);
	let short = |hash: &[u8; 32]| display::hex(&hash[..8]);
	let mut told = Vec::new();
	for (position, output) in (first..).zip(&body.made) {
		if output.amount == 0 {
			let at = display::commas(position);
			told.push(format!(
				"Name committed to, at position {}: {}",
				at,
				short(&output.key)
			));
		}
	}
	// A record put where the names had none is of a name registered:
	// and one put where they had one, or after another of the same
	// name in this block, of a name handed on.
	let mut seen = Vec::new();
	for (_, record) in &body.named {
		let place = record.name.place();
		let had = before.iter().find(|(at, _)| *at == place);
		let registered = !seen.contains(&place) && had.is_some_and(|(_, was)| was.is_none());
		seen.push(place);
		let what = match registered {
			true => "registered",
			false => "handed on",
		};
		told.push(format!(
			"Name '{}' {}: owner {}, value {}",
			record.name,
			what,
			short(&record.owner),
			crate::address::short(&record.value)
		));
	}
	told
}

/// What is told of the chain that the store has, as the node starts:
/// the height that the state was read at, which is where the chain is.
/// And how many blocks did not hold and were taken out, if any were.
/// Nothing, of a store that has no chain, and had nothing to pass over.
fn chain_line(loaded: &chain::Loaded) -> Option<String> {
	if loaded.headers == 0 && loaded.bodies == 0 && loaded.strays == 0 && loaded.bad.is_empty() {
		return None;
	}
	let height = display::commas(u64::from(loaded.chain.height()));
	let mut told = format!("Chain state read at height {}.", height);
	if !loaded.bad.is_empty() {
		let bad = display::commas(loaded.bad.len() as u64);
		told += &format!(" Blocks that do not hold taken out: {}.", bad);
	}
	Some(told)
}

/// Has the work of the first header of `network` known by what `store`
/// has of it, with the work not done: or does it, the first time, and
/// puts what it came to in the store ([`chain::save_first`]).
fn first_work(store: &mut Store, network: &Network) -> Result<(), Error> {
	// (Of the network that every node is of, it is known beforehand,
	// and no node does it.)
	if let Some(mix) = genesis::first_worked(network) {
		network.first_known(mix);
		return Ok(());
	}
	if let Some(mix) = chain::first_kept(store, network)? {
		network.first_known(mix);
		return Ok(());
	}
	let mix = network.beginning().mix;
	let mut txn = store.begin();
	chain::save_first(&mut txn, network, &mix)?;
	txn.commit()
}

/// How many times blocks are taken out of the store each time that it
/// is written to, at the most ([`chain::PRUNED_AT_ONCE`] each time).
const PRUNES: usize = 4;

/// What is told when the blocks of `count` heights, those under the
/// height `upto`, are to be taken out of the store: and when they have
/// been.
fn pruning_line(upto: u32, count: u32) -> String {
	format!(
		"Blocks under height {} are kept no longer: those of {} heights are being taken out of the store",
		display::commas(u64::from(upto)),
		display::commas(u64::from(count))
	)
}

fn pruned_line(upto: u32) -> String {
	format!(
		"Blocks under height {} are taken out of the store",
		display::commas(u64::from(upto))
	)
}

/// What is told when there was no room for `count` of what was to be
/// put in the store.
fn store_full_line(count: u64) -> String {
	let count = display::commas(count);
	format!("Store queue was full: {} peer updates not stored", count)
}

impl Server {
	/// A server that runs by `config`, keeps in `logs_path` each log that
	/// `config` gives no path of its own, and keeps its store in
	/// `data_path`.
	pub fn new(config: NodeConfig, logs_path: PathBuf, data_path: PathBuf) -> Self {
		Self {
			started: Instant::now(),
			typed: AtomicU64::new(0),
			config,
			logs_path,
			data_path,
			main_log: None,
			network: None,
			proofs: None,
			chain: OnceLock::new(),
			peers: OnceLock::new(),
			updates: OnceLock::new(),
			quit: Arc::new(AtomicBool::new(false)),
			aloud: Arc::new(AtomicBool::new(false)),
			asking: false,
			wallet: OnceLock::new(),
			submit: OnceLock::new(),
			timer: OnceLock::new(),
		}
	}

	/// The network that the node is of: the network's
	/// ([`crate::genesis`]), which is no setting of any node's.
	fn network(&self) -> Network {
		self.network.unwrap_or_else(genesis::network)
	}

	/// Who makes and checks the proofs of blocks: at the level that the
	/// chain is held to, unless the configuration says that blocks have
	/// none.
	fn proofs(&self, log: Option<MainLog>) -> Option<Arc<dyn Proofs>> {
		let made = || Arc::new(Later::new(self.network().work, log)) as Arc<dyn Proofs>;
		let by_config = || (!self.config.no_proofs).then(made);
		self.proofs.clone().or_else(by_config)
	}

	/// The chain, once the server runs.
	#[cfg(test)]
	fn chain(&self) -> Option<Shared> {
		self.chain.get().cloned()
	}

	/// Starts the node and runs it: opens the main log, the listener and
	/// the store, makes itself known to its peers, and then waits on the
	/// listener for ever, with as many threads as the configuration says.
	/// It returns only on an error, which it has told of by then, in the
	/// main log and on the standard error: what could not be done, with
	/// what, and why. The error itself says only why.
	pub fn start(&mut self) -> Result<(), Error> {
		self.asking = !self.config.no_prompt;
		let opened = self.open()?;
		let running = match self.run(opened) {
			Ok(running) => running,
			Err(err) => return Err(self.failed("Cannot start the threads of the server", err)),
		};
		// The prompt, where there is someone to type at it and to
		// read what it says: a thread of its own, which is not waited
		// for.
		// Where the terminal can be, the line being typed is edited
		// here, and what the node tells as it runs is written above it.
		let at_terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
		if !self.config.no_prompt && at_terminal {
			let mut edited = terminal::Prompt::new(Box::new(console::complete));
			let prompted = match edited.edited() {
				true => self.prompt(
					move |console, output| console::prompt_edited(console, &mut edited, output),
					io::stdout(),
				),
				false => self.prompt(
					|console, output| {
						console::prompt(
							console,
							io::stdin().lock(),
							output,
							io::stdin().is_terminal(),
						)
					},
					io::stdout(),
				),
			};
			if let Err(err) = prompted {
				return Err(self.failed("Cannot start the prompt", err));
			}
			self.aloud.store(true, Ordering::Relaxed);
		}
		let ended = running.0.recv();
		// Told to stop: the thread that writes has put in the store
		// what waited, and stopped, and the node stops with no error.
		if self.quit.load(Ordering::Relaxed) && matches!(ended, Ok(Ok(()))) {
			if let Some(log) = &mut self.main_log {
				log.log("Told to stop at the prompt: the node has stopped.");
			}
			return Ok(());
		}
		Err(self.stopped(ended))
	}

	/// The node as its prompt has it, once the server runs.
	pub fn console(&self) -> Option<Console> {
		Some(Console {
			chain: Arc::clone(self.chain.get()?),
			peers: Arc::clone(self.peers.get()?),
			mine_to: self.config.mine_to(),
			wallet: self.wallet.get()?.clone(),
			submit: self.submit.get().cloned(),
			now: time::now,
			timer: self.timer.get().cloned().unwrap_or_default(),
		})
	}

	/// Starts the prompt, on a thread of its own: `run` reads lines and
	/// has the console do what each says, writing to `output`
	/// ([`console::prompt`], [`console::prompt_edited`]). When it is
	/// told to stop the node, what waits to be put in the store is, and
	/// the node then stops ([`Server::start`]). When there is no more
	/// for it to read, it ends, and the node runs on.
	fn prompt<W: Write + Send + 'static>(
		&self,
		run: impl FnOnce(&Console, &mut W) -> Ended + Send + 'static,
		mut output: W,
	) -> Result<(), Error> {
		let (Some(console), Some(updates)) = (self.console(), self.updates.get()) else {
			return Err(Code::Fault.into());
		};
		let (updates, quit) = (updates.clone(), Arc::clone(&self.quit));
		let prompt = thread::Builder::new().name(String::from("prompt"));
		prompt.spawn(move || {
			let _ = output.write_all(console::GREETING.as_bytes());
			match run(&console, &mut output) {
				Ended::Quit => {
					// No more blocks of its own: and what the store
					// is to have, it has before the node stops.
					chained(&console.chain).mining = false;
					quit.store(true, Ordering::Relaxed);
					updates.close();
				}
				Ended::Closed => {
					let _ = output.write_all(console::CLOSED.as_bytes());
				}
			}
		})?;
		Ok(())
	}

	/// Tells in the main log, if it is open, and on the standard error
	/// that `what` could not be done, and that `err` is why, and gives
	/// the error back.
	fn failed(&mut self, what: &str, err: Error) -> Error {
		match &mut self.main_log {
			Some(log) => log.failed(what, err),
			None => err,
		}
	}

	/// What the node stops with, when `ended` is what came of waiting
	/// for a thread of it to stop. The threads do not stop but on an
	/// error, and the first of them that does stops the node. One that
	/// stops with none, or all of them being gone with nothing said, is
	/// a fault in the program: the node does not stop as if all were
	/// well.
	fn stopped(&mut self, ended: Result<Result<(), Error>, RecvError>) -> Error {
		match ended {
			Ok(Err(err)) => err,
			Ok(Ok(())) | Err(_) => {
				let what = "A thread of the server stopped";
				self.failed(what, Error::new(Code::Fault))
			}
		}
	}

	/// Opens the main log, writes the configuration to it, and opens the
	/// listener, a UDP socket at the address and port of the
	/// configuration, and the store.
	fn open(&mut self) -> Result<Opened, Error> {
		let main_log = Config {
			path: self.config.main_log_path(&self.logs_path),
			max_age: self.config.main_log_max_age,
			max_size: self.config.main_log_max_size,
			// The threads of the server all write to it.
			sync: true,
		};
		let mut main_log = MainLog::new(main_log);
		// What is written as the node starts is for whoever starts it to
		// see, and goes to the standard error too.
		// All the times in the logs are by this time, and it is said
		// here, once, which that is.
		let at = Moment::of(time::now()).date_time();
		main_log.log_all(&format!("Server starting up at {} UTC.", at));
		// The store first: the id of the node, which is in it, is written
		// with the configuration.
		let store_path = self.data_path.join(STORE_FILE);
		let of_store = |what: &str| format!("{} the store '{}'", what, store_path.display());
		let mut store = Store::open(&store_path)
			.map_err(|err| main_log.failed(&of_store("Cannot open"), err))?;
		let id = peers::node_id(&mut store)
			.map_err(|err| main_log.failed(&of_store("Cannot get the id of the node from"), err))?;
		// And the peers of the last time the node ran: how many there
		// are is written with it too.
		let known = peers::load(&store)
			.map_err(|err| main_log.failed(&of_store("Cannot read the peers from"), err))?;
		let anchors = peers::load_anchors(&store)
			.map_err(|err| main_log.failed(&of_store("Cannot read the anchors from"), err))?;
		let mut known: Vec<(SocketAddr, u64, bool)> = known
			.into_iter()
			.map(|(addr, peer)| (addr, peer.last_seen, peer.sought))
			.collect();
		// If there are more than the store is to have, as there may be
		// when that is set lower than it was, those that it is longest
		// since they were seen are taken out of it.
		let most = self.config.max_stored_peers;
		if known.len() > most {
			known.sort_by_key(|&(addr, seen, _)| (std::cmp::Reverse(seen), addr));
			let mut txn = store.begin();
			let mut forgotten = Ok(());
			for (addr, _, _) in known.drain(most..) {
				forgotten = forgotten.and_then(|()| peers::forget(&mut txn, &addr));
			}
			forgotten
				.and_then(|()| txn.commit())
				.map_err(|err| main_log.failed(&of_store("Cannot write to"), err))?;
		}
		main_log.log_all_no_header(SPACER);
		self.log_config(&mut main_log, &id, known.len());
		main_log.log_all_no_header(SPACER);
		// Datagrams that come faster than the threads take them wait in
		// a buffer that the system keeps for the socket, and when that
		// is full they are lost there, unseen by the node. Its size is
		// not set here: it is what the system gives a socket, which
		// whoever runs the node may make larger. On Linux that is
		// `net.core.rmem_default`, which is 212,992 bytes unless set.
		let addr = self.config.listener;
		let listener = UdpSocket::bind(addr).map_err(|err| {
			main_log.failed(&format!("Cannot listen on udp {}", addr), err.into())
		})?;
		// The cookies of this run are good for this run alone.
		let secret =
			random::bytes().map_err(|err| main_log.failed("Cannot get random bytes", err))?;
		let peers = Peers::new(id, secret)
			.forget_after(self.config.peer_max_age)
			.with_limits(Limits {
				live: self.config.max_live_peers,
				outbound: self.config.max_outbound_peers,
				stored: most,
				unconfirmed: self.config.max_unconfirmed_peers,
				per_host: self.config.max_peers_per_host,
				per_network: self.config.max_peers_per_network,
				ban_strikes: self.config.ban_strikes,
				ban_for: self.config.ban_seconds.saturating_mul(1000),
				// (PINGS of them, between the first and the peer's being
				// dropped.)
				ping_after: self.config.ping_after,
				ping_again: (self.config.peer_drop.saturating_sub(self.config.ping_after))
					/ u64::from(peers::PINGS),
			});
		peers.know(&known);
		peers.anchor(&anchors);
		let seeds: Vec<SocketAddr> = self
			.config
			.peers
			.iter()
			.copied()
			.map(message::canonical)
			.collect();
		peers.seed(&seeds);
		// The network, if it is a dev network: and the state that it
		// begins with, if it begins with one, before the state is opened.
		#[cfg(any(test, feature = "dev"))]
		self.open_dev(&mut store, &mut main_log)?;
		// The work of the network's first header, which every node does
		// to know the header: done the first time that the node starts,
		// and kept. It takes the cache that all work is done with, which
		// is long to make: that is made meanwhile, by a thread of its
		// own, for the headers that come.
		let network = self.network();
		first_work(&mut store, &network)
			.map_err(|err| main_log.failed(&of_store("Cannot keep the first header in"), err))?;
		let cache = network.work.log_cache;
		let warmed = thread::Builder::new().name("work".into());
		let _ = warmed.spawn(move || {
			crate::work::cache(cache);
		});
		// And the state, beside the store, in the directory that the store
		// holds for this process alone: as many blocks are kept to undo
		// as the node is to take back.
		let undo = self.config.max_undo_blocks.min(pagewindow::MOST);
		let first = self.network().beginning().id();
		let kept = kept::open(&self.data_path, first, undo).map_err(|err| {
			let what = format!(
				"Cannot open the state '{}'",
				self.data_path.join(kept::STATE_FILE).display()
			);
			main_log.failed(&what, err)
		})?;
		// And the chain that the store has: what it has of it that
		// does not hold is taken out.
		let proofs = self.proofs(main_log.share().ok());
		let mut loaded = chain::load(&store, kept.state(), self.network(), proofs)
			.map_err(|err| main_log.failed(&of_store("Cannot read the chain from"), err))?;
		// The proofs of blocks that come are checked by the threads
		// that they come to, with the chain let go: where proofs can
		// be checked so.
		loaded.chain.defer_proofs();
		if !loaded.bad.is_empty() {
			let mut txn = store.begin();
			let mut forgotten = Ok(());
			for id in &loaded.bad {
				forgotten = forgotten.and_then(|()| chain::forget_body(&mut txn, id));
			}
			forgotten
				.and_then(|()| txn.commit())
				.map_err(|err| main_log.failed(&of_store("Cannot write to"), err))?;
		}
		if let Some(line) = chain_line(&loaded) {
			main_log.log_all(&line);
		}
		// And on a dev network, the chain made as long as it is to be.
		#[cfg(any(test, feature = "dev"))]
		let kept = {
			let mut kept = kept;
			let (config, chain) = (&self.config, &mut loaded.chain);
			devnode::lengthen(config, (&mut store, &mut kept), chain, &mut main_log)
				.map_err(|err| main_log.failed("Cannot make the dev network's chain", err))?;
			kept
		};
		// The wallet: read from its file, or made, of a phrase of its
		// own, if there is none; or made again from its phrase.
		let wallet = match self.config.no_wallet {
			true => None,
			false => Some(self.open_wallet(&mut main_log)?),
		};
		self.main_log = Some(main_log);
		Ok(Opened {
			listener,
			store,
			kept,
			peers,
			chain: loaded.chain,
			wallet,
		})
	}

	/// The wallet, as the node opens: read from its file, with its
	/// password if it has one; or made, of a new phrase, which is shown
	/// once; or made again from its phrase (`--restore`). Neither the
	/// phrase nor the password is written anywhere but the terminal.
	fn open_wallet(&self, main_log: &mut MainLog) -> Result<Wallet, Error> {
		let path = self.data_path.join(WALLET_FILE);
		if self.config.restore {
			let what = format!(
				"Cannot make the wallet again from its phrase, in '{}'",
				path.display()
			);
			let wallet = self
				.restore(&path)
				.map_err(|err| main_log.failed(&what, err))?;
			let made = format!(
				"Wallet made again from its phrase, kept in '{}': it finds what was paid to it as it reads the chain",
				path.display()
			);
			main_log.log_all(&made);
			return Ok(wallet);
		}
		let what = format!("Cannot open the wallet '{}'", path.display());
		// A password that is typed wrong is asked for again: three times
		// in all.
		let mut tries = 0;
		let (wallet, phrase) = loop {
			let network = self.network().identity();
			match Wallet::open_with(&path, &network, &mut |asked| self.password(asked)) {
				Err(err)
					if err.code() == Code::WalletPassword
						&& self.at_terminal()
						&& !self.config.no_password
						&& tries < 2 =>
				{
					tries += 1;
					eprintln!("That is not the wallet's password.");
				}
				opened => break opened.map_err(|err| main_log.failed(&what, err))?,
			}
		};
		if let Some(words) = phrase {
			// Shown where it is not kept: the terminal, and not a file
			// that what the node writes goes to.
			match (self.asking, io::stdout().is_terminal()) {
				(true, true) => print!("{}", console::shown_phrase(&words)),
				(true, false) => main_log.log_all(
					"The wallet's phrase is not shown here, where it could be kept: 'seed' at the prompt shows it",
				),
				(false, _) => {}
			}
		}
		Ok(wallet)
	}

	/// Whether the wallet's password and phrase may be asked for: as the
	/// node starts, at a terminal.
	fn at_terminal(&self) -> bool {
		self.asking && io::stdin().is_terminal()
	}

	/// The wallet's password, as opening it asks: from the file that the
	/// configuration names, or typed at the terminal; or, where there is
	/// neither, none for a new wallet.
	fn password(&self, asked: Ask) -> Result<String, Error> {
		// None, and none asked for: a wallet that has one is not opened.
		if self.config.no_password {
			return Ok(String::new());
		}
		if let Some(file) = &self.config.password_file {
			let text = fs::read_to_string(file)?;
			return Ok(String::from(text.lines().next().unwrap_or("")));
		}
		let secret = |asking: &str| -> Result<String, Error> {
			let began = Instant::now();
			let typed = terminal::ask_secret(asking);
			self.typed_for(began);
			Ok(typed?.unwrap_or_default())
		};
		match (asked, self.at_terminal()) {
			(Ask::Unlock, true) => secret("Wallet password: "),
			(Ask::New, true) => loop {
				let first = secret("A password for the wallet (nothing, for none): ")?;
				if first.is_empty() || secret("The same again: ")? == first {
					return Ok(first);
				}
				eprintln!("They are not the same.");
			},
			(Ask::New, false) => Ok(String::new()),
			(Ask::Unlock, false) => Err(Code::NoTerminal.into()),
		}
	}

	/// Notes that the node waited on the terminal since `began`.
	fn typed_for(&self, began: Instant) {
		let waited = began.elapsed().as_millis() as u64;
		self.typed.fetch_add(waited, Ordering::Relaxed);
	}

	/// What is told when the node is ready: with how long it took to
	/// start, but for what it waited on the terminal.
	fn ready_line(&self) -> String {
		let waited = Duration::from_millis(self.typed.load(Ordering::Relaxed));
		let took = self.started.elapsed().saturating_sub(waited);
		let took = display::commas(took.as_millis() as u64);
		format!("Server is ready! [Started in {}ms]", took)
	}

	/// The wallet, made again from its phrase, typed at the terminal: in
	/// `path`, where there is no wallet.
	fn restore(&self, path: &Path) -> Result<Wallet, Error> {
		if !self.at_terminal() {
			return Err(Code::NoTerminal.into());
		}
		if path.exists() {
			return Err(Code::WalletExists.into());
		}
		let entropy = loop {
			let began = Instant::now();
			let typed = terminal::ask_line("The wallet's 12 words: ");
			self.typed_for(began);
			let Some(words) = typed? else {
				return Err(Code::NoTerminal.into());
			};
			match phrase::entropy(&words) {
				Ok(entropy) => break entropy,
				Err(why) => eprintln!("{}: type them again.", why),
			}
		};
		let password = self.password(Ask::New)?;
		Wallet::restore(path, &self.network().identity(), &entropy, &password)
	}

	/// Sets the threads of the server to work: one that writes to the
	/// store, and as many as the configuration says that wait on the
	/// listener, all on the one socket, so that a datagram that comes in
	/// goes to one of them, whichever is waiting. Then makes the node
	/// known to the peers of the configuration and to those of the store.
	/// When they are all at work, the node is ready, and says so.
	/// What the pool asks, as the node is told: of so many bytes, and the
	/// least fee, the weights, how long what a full pool asks takes to
	/// fall back, how long a transaction waits, and the reserve. The least
	/// output follows the least fee.
	fn pool_policy(&self) -> pool::Policy {
		let c = &self.config;
		pool::Policy {
			min_fee_per_unit: c.min_fee,
			weights: c.weights,
			dust: c.min_fee.saturating_mul(c.weights.input),
			half_life_secs: c.fee_half_life,
			expiry_secs: c.pool_expiry,
			reserve_percent: c.reserve,
			..pool::Policy::sized(c.pool_size << 20)
		}
	}

	fn run(&self, opened: Opened) -> Result<Running, Error> {
		// The main log is there once the server is open.
		let Some(main) = &self.main_log else {
			return Err(Code::Fault.into());
		};
		let Opened {
			listener,
			store,
			kept,
			peers,
			chain,
			wallet,
		} = opened;
		// The long work of the miner is divided among as many threads
		// as were said, if it was said: for all of the process.
		if let Some(threads) = self.config.mine_threads {
			crate::par::set_threads(threads);
		}
		// The wallet comes to where the chain is, before anything
		// else is done.
		let wallet = match wallet {
			Some(mut wallet) => {
				wallet.min_confirmations(self.config.min_confirmations);
				wallet.unpaid_most(self.config.max_unpaid);
				let policy = self.pool_policy();
				wallet.fees(policy.weights, policy.dust);
				let kept = match wallet.follow(&chain) {
					true => wallet.save(),
					false => Ok(()),
				};
				kept.map_err(|err| {
					main.share().map_or_else(
						|shared| shared,
						|mut log| log.failed("Cannot write the wallet", err),
					)
				})?;
				Some(Arc::new(Mutex::new(wallet)))
			}
			None => None,
		};
		let _ = self.wallet.set(wallet.clone());
		// The threads that listen wait for a datagram for as long as
		// none comes: when the node is to stop, each is sent one, by the
		// thread that keeps the time ([`Listener::keep_time`]).
		let (listener, peers) = (Arc::new(listener), Arc::new(peers));
		// The leaves that the node's miner gives its blocks, and the
		// consensus files that it holds.
		let held = consensus::load_held(&store).map_err(|err| {
			main.share().map_or_else(
				|log| log,
				|mut log| log.failed("Cannot read the store", err),
			)
		})?;
		let own = auxiliary::load_own(&store).map_err(|err| {
			main.share().map_or_else(
				|log| log,
				|mut log| log.failed("Cannot read the store", err),
			)
		})?;
		// A node that is far behind the chain begins from its proof,
		// some blocks under the best header.
		let mut sync = Sync::new();
		let blocks = |count: usize| count.min(u32::MAX as usize) as u32;
		sync.point = blocks(self.config.sync_point);
		sync.behind = blocks(self.config.sync_behind);
		sync.loose_most = self.config.max_tx_size.min(u32::MAX as usize) as u32;
		(sync.fetches_at_once, sync.pass_over) =
			(Some(self.config.block_fetches), Some(self.config.pass_over));
		sync.sync_peers = Some(self.config.sync_peers);
		sync.budget_first(self.config.sync_budget_first);
		sync.headers_wait = Some(self.config.sync_headers_wait);
		// (A block that has come whole is read with the chain let go of.)
		sync.beside = true;
		// What proofs are made and checked by is made ready beside, as
		// the node starts: so that the first block does not wait for
		// it.
		if let Some(proofs) = chain.proofs() {
			let ready = thread::Builder::new().name(String::from("setup"));
			ready.spawn(move || proofs.ready())?;
		}
		// The node holds sessions for wallets, if it is a relay. (Its
		// wallet is online a little later: see below.)
		let relay = self.config.relay.then(|| {
			Relay::with(crate::relay::Limits {
				sessions: self.config.max_sessions,
				..self.config.relay_limits
			})
		});
		let numbered = chance().map_or(0, |bytes| {
			u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes"))
		});
		let names = self.config.all_seeds();
		let chain = Arc::new(Mutex::new(Chained {
			chain,
			sync,
			pool: Pool::with_policy(self.pool_policy()),
			mining: !self.config.no_mine,
			idle: self.config.no_mine,
			aux: Aux::new(own),
			consensus: Consensus::new(held),
			relay,
			online: None,
			seeds: vec![None; names.len()],
			routed: {
				let mut routed = Routed::new(numbered).with_limits(self.config.way_limits);
				routed.beside();
				routed
			},
			relay_key: None,
			handshakes: None,
			aside: Vec::new(),
			asked: VecDeque::new(),
			asked_most: self.config.max_slates_per_minute,
			asked_again: HashMap::new(),
			untold: Untold::default(),
			invoice_for: self.config.invoice_expiry / 1000,
			auto_receive: !self.config.no_auto_receive,
			resolved: HashMap::new(),
			onion: Onion::default(),
			publishing: HashMap::new(),
			max_names: self.config.max_names,
			naming: HashMap::new(),
			pool_file: Some(self.data_path.join(POOL_FILE)),
			pool_kept: (time::now(), (0, 0, 0)),
			told: (0, [0; 32]),
			mine_until: None,
		}));
		// The wallet is online, with a key that signs of its seed, and is
		// reached by the names under names that it holds, too. A node that
		// relays relays ways too, in onion mode, by its wallet's key, which
		// the consensus file knows it by, and by a handshake key that it
		// signs with that. A signature is a third of a second to make,
		// and seconds on a slow machine: so all that the wallet signs is
		// signed beside, by a thread of its own, and the wallet is online
		// a little after the node is ready. But a relay that has no
		// handshake key kept from before makes its first before it is
		// ready: a way opened through a relay that has none yet is
		// answered nothing, and whoever opened it goes by that relay no
		// more for a while.
		if let Some(wallet) = wallet.clone() {
			let signer = Signer {
				wallet,
				relays: self.config.relay,
				kept: self.data_path.join(HANDSHAKE_FILE),
			};
			let weak = Arc::downgrade(&chain);
			let beside = thread::Builder::new().name(String::from("online"));
			match signer.relays && !signer.kept.is_file() {
				true => {
					let identity = signer.begin(&chain);
					beside.spawn(move || signer.keep(identity, weak))?;
				}
				false => {
					let shared = Arc::clone(&chain);
					beside.spawn(move || {
						let identity = signer.begin(&shared);
						drop(shared);
						signer.keep(identity, weak)
					})?;
				}
			}
		}
		// The pool as it was kept when the node last ran: each that holds
		// still, taken again as it came.
		if let Ok(bytes) = fs::read(self.data_path.join(POOL_FILE)) {
			let mut guard = chained(&chain);
			let Chained { chain, pool, .. } = &mut *guard;
			let (state, height) = ((chain.outputs(), chain.names()), chain.height() + 1);
			let taken = pool.load(&bytes, state, height, time::now() / 1000);
			guard.pool_kept.1 = guard.pool.mark();
			drop(guard);
			if taken > 0 {
				let told = match taken {
					1 => String::from("The pool has 1 transaction kept from the last run"),
					_ => format!("The pool has {} transactions kept from the last run", taken),
				};
				if let Ok(mut log) = main.share() {
					log.log(&told);
				}
			}
		}
		// What the wallet sent that no block has yet is in the pool
		// again, as it was signed, if it was not kept there.
		if let Some(wallet) = &wallet {
			let unconfirmed = purse(wallet).unconfirmed();
			let mut guard = chained(&chain);
			let Chained { chain, pool, .. } = &mut *guard;
			let (state, height) = ((chain.outputs(), chain.names()), chain.height() + 1);
			for transaction in unconfirmed {
				let _ = pool.take(transaction, state, height, time::now() / 1000);
			}
		}
		// The first to run is the one that is kept.
		let _ = self.chain.set(Arc::clone(&chain));
		let _ = self.peers.set(Arc::clone(&peers));
		let (stopped, results) = mpsc::channel();
		// No more wait to be written than the store is to have of peers,
		// and as many again for those it is to have no longer.
		let (updates, queue) = updates(
			self.config
				.max_stored_peers
				.saturating_mul(2)
				.max(MIN_PENDING),
		);
		// What became of the state as the chain was read, if blocks
		// were applied to come to where it is: which is kept as what a
		// node does after is.
		for change in chained(&chain).chain.changes() {
			updates.keep(Keep::State(change));
		}
		// The state as the store's is now is the one that is given, until
		// it is written again.
		let read = (Stored::of(&store), kept.snapshot(), 0);
		queue.wrote(read, kept.coming());
		let _ = self.updates.set(updates.clone());
		// The store and the state are the one thread's alone: the others
		// send it what is to be written, and do not wait for the disk.
		let log = || main.share();
		let (mut main_log, mut full_log) = (log()?, log()?);
		let store_path = self.data_path.join(STORE_FILE);
		let every = Duration::from_millis(self.config.peer_store_interval);
		let keep = u32::try_from(self.config.keep_blocks).unwrap_or(u32::MAX);
		start("writer", &stopped, log()?, move || {
			// What stops it is told of here, where it is known what it
			// was that could not be written to.
			let wrote = write((store, kept), queue, (every, keep), |told| {
				full_log.log(&told)
			});
			wrote.map_err(|err| {
				let what = format!("Cannot write to the store '{}'", store_path.display());
				main_log.failed(&what, err)
			})
		})?;
		// And so is the request log another's: the threads that listen
		// hand it each request when it is done with, and do not wait.
		let (requests, queue) = request::channel(self.config.request_log_queue);
		let requests = requests.verbose(self.config.verbose_request_log);
		let request_log = Logger::new(Config {
			path: self.config.request_log_path(&self.logs_path),
			max_age: self.config.request_log_max_age,
			max_size: self.config.request_log_max_size,
			// The one thread writes to it.
			sync: false,
		});
		// What it cannot write, it tells of in the main log. Where no
		// log of requests is asked for, none is written: what the
		// threads that listen hand over goes nowhere.
		if self.config.logs_requests() {
			let mut main_log = log()?;
			start_until_quit("request-log", &stopped, log()?, move || {
				queue.write(request_log, |told| main_log.log(&told));
				Ok(())
			})?;
		}
		// And the log of statistics a third's, which wakes to write a
		// line of what the others have counted.
		let counted = Arc::new(Stats::default());
		let stat_log = Logger::new(Config {
			path: self.config.stat_log_path(&self.logs_path),
			max_age: self.config.stat_log_max_age,
			max_size: self.config.stat_log_max_size,
			sync: false,
		});
		let (stat_stats, stat_peers) = (Arc::clone(&counted), Arc::clone(&peers));
		// (What the node holds for others is the chain's to say: which
		// is held for no longer than it takes to read four numbers, and
		// not kept from being let go of when the node stops.)
		let stat_chain = Arc::downgrade(&chain);
		let mut main_log = log()?;
		start("stat-log", &stopped, log()?, move || {
			let gauges = || {
				let held = stat_chain.upgrade().map(|shared| {
					let guard = chained(&shared);
					let relay = guard.relay.as_ref();
					let (sessions, held) = relay.map_or((0, 0), |of| (of.sessions(), of.held()));
					let evicted = guard.routed.evicted() + relay.map_or(0, Relay::evicted);
					(guard.routed.counts().0, sessions, held, evicted)
				});
				let (ways, sessions, held, evicted) = held.unwrap_or_default();
				Gauges {
					peers: stat_peers.known_len() as u64,
					peers_live: stat_peers.len() as u64,
					ways: ways as u64,
					sessions: sessions as u64,
					held: held as u64,
					evicted,
				}
			};
			stats::write(stat_log, &stat_stats, gauges, |told| main_log.log(&told));
			Ok(())
		})?;
		let served = Arc::new(Served::default());
		// The parts that peers ask for wait their turn, and go out at a
		// pace, from a thread of their own.
		let serving = Arc::new(Serving {
			serve: Mutex::new(Serve::new(
				self.config.serve_chunks_per_second,
				(self.config.serve_queue, self.config.serve_queue_per_peer),
				self.config.serve_peers_at_once,
			)),
		});
		let timer = Arc::new(Timer::default());
		let _ = self.timer.set(Arc::clone(&timer));
		let link = |name: String, thread: usize| -> Result<Listener, Error> {
			Ok(Listener {
				timer: Arc::clone(&timer),
				name,
				thread,
				stats: Arc::clone(&counted),
				peer_max_age: self.config.peer_max_age,
				requests: requests.clone(),
				socket: Arc::clone(&listener),
				peers: Arc::clone(&peers),
				updates: updates.clone(),
				// Each thread has a logger of its own to the main log.
				main_log: log()?,
				debug: self.config.debug,
				chain: Some(Arc::clone(&chain)),
				wallet: wallet.clone(),
				served: Arc::clone(&served),
				aloud: Arc::clone(&self.aloud),
				serving: Some(Arc::clone(&serving)),
				quit: Arc::clone(&self.quit),
			})
		};
		for thread in 0..self.config.threads {
			let listener = link(format!("thread {}", thread), thread)?;
			let name = format!("listener-{}", thread);
			start_until_quit(&name, &stopped, log()?, move || listener.receive())?;
		}
		// One more keeps the time: every second it does what is to be
		// done every so often, and first of all, now, makes the node
		// known to the peers it was told of and to those of the store.
		// Between, it looks at what is asked of the peers when that is
		// due, and sends the parts that peers ask for, each in its turn.
		// (What it holds tells the thread that looks up the seeds, by
		// being let go, that the node has stopped.)
		let keeper = link(String::from("tick"), self.config.threads)?;
		let (running, ended) = mpsc::channel::<()>();
		let listeners = self.config.threads;
		start_until_quit("tick", &stopped, log()?, move || {
			let _running = running;
			keeper.keep_time(listeners);
			Ok(())
		})?;
		// And one mines, unless the node is not to: what it mines pays
		// the key that the configuration says, or with none, what
		// nobody has the key of, which is the node's own id.
		// What the prompt gives a transaction to the node by: which
		// is how one that the wallet made comes to the node.
		let taker = Mutex::new(link(String::from("prompt"), self.config.threads + 2)?);
		let submit: Submit = Arc::new(move |transaction| {
			let mut taker = taker.lock().unwrap_or_else(PoisonError::into_inner);
			taker.submit(transaction)
		});
		// On a dev network, transactions made at a pace by a thread of
		// their own, if the node is to make them, and given to the node as
		// the wallet's are.
		#[cfg(any(test, feature = "dev"))]
		{
			let dev = &self.config.dev;
			let fill = dev.fill_outputs.or(dev.genesis_outputs);
			if let (Some(rate), Some(fill)) = (dev.load, fill) {
				let loader = link(String::from("load"), self.config.threads + 3)?;
				let submit = Arc::clone(&submit);
				start_until_quit("load", &stopped, log()?, move || {
					loader.load(fill, rate, submit);
					Ok(())
				})?;
			}
		}
		let _ = self.submit.set(submit);
		if !self.config.no_mine {
			let to = self.config.mine_to();
			let table = self.config.pow_table_path(&self.data_path);
			let leaves = self.config.max_block_leaves;
			let miner = link(String::from("miner"), self.config.threads + 1)?;
			// On a dev network, full blocks of what the chain began with,
			// if it is to make them; and no block above a height, if it
			// is told one.
			#[cfg(any(test, feature = "dev"))]
			let (most, full) = {
				let dev = &self.config.dev;
				let plan = |(outputs, spends)| crate::dev::plan(outputs, spends);
				(dev.blocks, dev.fill_outputs.zip(dev.fill.map(plan)))
			};
			#[cfg(not(any(test, feature = "dev")))]
			let most = None;
			// (And, on a dev network, at a pace, if it is told one.)
			#[cfg(any(test, feature = "dev"))]
			let pace = (self.config.dev.blocks_after, self.config.dev.block_every);
			#[cfg(not(any(test, feature = "dev")))]
			let pace = (None, None);
			start_until_quit("miner", &stopped, log()?, move || {
				#[cfg(any(test, feature = "dev"))]
				if let Some((fill, plan)) = full {
					miner.mine_full(fill, plan, (most, pace.1));
					return Ok(());
				}
				miner.mine(to, &table, leaves, (most, pace));
				Ok(())
			})?;
		}
		// The seeds are looked up by a thread of their own: a name may
		// take its time, and nothing waits for it.
		if !names.is_empty() {
			let (seeded, mut told) = (Arc::clone(&peers), log()?);
			let shared = Arc::clone(&chain);
			let thread = thread::Builder::new().name(String::from("seeds"));
			thread.spawn(move || look_up(names, (&seeded, &shared), &mut told, ended))?;
		}
		log()?.log_all(&self.ready_line());
		Ok((results, peers))
	}

	/// Each setting by its name, as it is written to the log: a path as it
	/// is used, not as it was given, and every string between quotes, so
	/// that a space or a newline in it can be seen.
	fn settings(&self, id: &Id, known: usize) -> Vec<(&'static str, String)> {
		let c = &self.config;
		let dir = &self.logs_path;
		let quoted = |path: &Path| format!("'{}'", path.display());
		let routes = (crate::relay::Limits {
			sessions: c.max_sessions,
			..c.relay_limits
		})
		.fitted()
		.routes;
		// A limit of 0 is no limit: the log is not rotated on that account.
		let max_age = |millis: u64| match millis {
			0 => String::from("none"),
			millis => display::age(millis),
		};
		let max_size = |bytes: u64| match bytes {
			0 => String::from("none"),
			bytes => display::size(bytes),
		};
		let seeds = match c.all_seeds() {
			seeds if seeds.is_empty() => String::from("none"),
			seeds => seeds.join(", "),
		};
		let peers: Vec<String> = c.peers.iter().map(SocketAddr::to_string).collect();
		let peers = match peers.len() {
			0 => String::from("none"),
			_ => peers.join(", "),
		};
		vec![
			// The first half of it, which is enough to tell nodes apart.
			("node_id", display::hex(&id[..16])),
			("logs_path", quoted(dir)),
			("main_log", quoted(&c.main_log_path(dir))),
			("main_log_max_age", max_age(c.main_log_max_age)),
			("main_log_max_size", max_size(c.main_log_max_size)),
			("stat_log", quoted(&c.stat_log_path(dir))),
			("stat_log_max_age", max_age(c.stat_log_max_age)),
			("stat_log_max_size", max_size(c.stat_log_max_size)),
			(
				"request_log",
				match c.logs_requests() {
					true => quoted(&c.request_log_path(dir)),
					false => String::from("none"),
				},
			),
			("request_log_max_age", max_age(c.request_log_max_age)),
			("request_log_max_size", max_size(c.request_log_max_size)),
			(
				"request_log_queue",
				display::commas(c.request_log_queue as u64),
			),
			("listener", c.listener.to_string()),
			("threads", display::commas(c.threads as u64)),
			("peers", peers),
			("seeds", seeds),
			("no_seeds", c.no_seeds.to_string()),
			("relay", c.relay.to_string()),
			("max_sessions", display::commas(c.max_sessions as u64)),
			("max_names", display::commas(c.max_names as u64)),
			("min_confirmations", c.min_confirmations.to_string()),
			("max_unpaid", display::commas(c.max_unpaid as u64)),
			(
				"max_slates_per_minute",
				display::commas(c.max_slates_per_minute as u64),
			),
			("no_auto_receive", c.no_auto_receive.to_string()),
			("invoice_expiry", display::age(c.invoice_expiry)),
			// Those that the store has from the last time the node ran.
			("known_peers", display::commas(known as u64)),
			("peer_max_age", max_age(c.peer_max_age)),
			("peer_store_interval", display::age(c.peer_store_interval)),
			("max_live_peers", display::commas(c.max_live_peers as u64)),
			(
				"max_outbound_peers",
				display::commas(c.max_outbound_peers as u64),
			),
			(
				"max_stored_peers",
				display::commas(c.max_stored_peers as u64),
			),
			(
				"max_unconfirmed_peers",
				display::commas(c.max_unconfirmed_peers as u64),
			),
			(
				"max_peers_per_host",
				display::commas(c.max_peers_per_host as u64),
			),
			(
				"max_peers_per_network",
				display::commas(c.max_peers_per_network as u64),
			),
			("ban_strikes", c.ban_strikes.to_string()),
			("ban_seconds", display::commas(c.ban_seconds)),
			(
				"serve_chunks_per_second",
				display::commas(c.serve_chunks_per_second as u64),
			),
			("serve_queue", display::commas(c.serve_queue as u64)),
			(
				"serve_queue_per_peer",
				display::commas(c.serve_queue_per_peer as u64),
			),
			(
				"serve_peers_at_once",
				display::commas(c.serve_peers_at_once as u64),
			),
			("data_path", quoted(&self.data_path)),
			("no_mine", c.no_mine.to_string()),
			("pow_table", quoted(&c.pow_table_path(&self.data_path))),
			("sync_point", display::commas(c.sync_point as u64)),
			("sync_behind", display::commas(c.sync_behind as u64)),
			("max_undo_blocks", display::commas(c.max_undo_blocks as u64)),
			("keep_blocks", display::commas(c.keep_blocks as u64)),
			(
				"max_block_leaves",
				display::commas(c.max_block_leaves as u64),
			),
			("max_tx_size", display::size(c.max_tx_size as u64)),
			("pool_size", display::size((c.pool_size as u64) << 20)),
			("min_fee", display::commas(c.min_fee)),
			("weight_input", c.weights.input.to_string()),
			("weight_output", c.weights.output.to_string()),
			("weight_commit", c.weights.commit.to_string()),
			("weight_reveal", c.weights.reveal.to_string()),
			("weight_update", c.weights.update.to_string()),
			("fee_half_life", display::age(c.fee_half_life * 1000)),
			("pool_expiry", display::age(c.pool_expiry * 1000)),
			("reserve", c.reserve.to_string()),
			("ping_after", display::age(c.ping_after)),
			("peer_drop", display::age(c.peer_drop)),
			("block_fetches", c.block_fetches.to_string()),
			("pass_over", display::age(c.pass_over)),
			("sync_peers", c.sync_peers.to_string()),
			("no_prompt", c.no_prompt.to_string()),
			("no_wallet", c.no_wallet.to_string()),
			("restore", c.restore.to_string()),
			// Where the password is, and never what it is.
			(
				"password_file",
				c.password_file
					.as_deref()
					.map_or(String::from("none"), quoted),
			),
			("no_password", c.no_password.to_string()),
			// How much is held for others: by a relay, and of the ways
			// through the node.
			(
				"max_sessions_per_host",
				display::commas(c.relay_limits.sessions_each_host as u64),
			),
			(
				"max_sessions_per_way",
				display::commas(c.relay_limits.sessions_each_way as u64),
			),
			("max_held", display::commas(c.relay_limits.held as u64)),
			(
				"max_held_per_giver",
				display::commas(c.relay_limits.held_each_giver as u64),
			),
			(
				"max_held_per_recipient",
				display::commas(c.relay_limits.held_each_for as u64),
			),
			// (As the relay holds them: no fewer than so many a session.)
			("max_routes", display::commas(routes as u64)),
			(
				"max_routes_per_wallet",
				display::commas(c.relay_limits.routes_each as u64),
			),
			("max_asked", display::commas(c.relay_limits.asked as u64)),
			(
				"max_asked_per_host",
				display::commas(c.relay_limits.asked_each as u64),
			),
			("max_ways", display::commas(c.way_limits.most as u64)),
			(
				"max_ways_per_host",
				display::commas(c.way_limits.each_host as u64),
			),
			(
				"way_opens_per_second",
				display::commas(c.way_limits.opens as u64),
			),
			("way_idle", display::age(c.way_limits.idle)),
			("way_rate", display::size(c.way_limits.rate)),
			("way_burst", display::size(c.way_limits.burst)),
			("request_logs_enabled", c.request_logs_enabled.to_string()),
			(
				"mine_threads",
				match c.mine_threads {
					Some(threads) => display::commas(threads as u64),
					None => String::from("one per processor"),
				},
			),
			("sync_budget_first", c.sync_budget_first.to_string()),
			("sync_headers_wait", display::age(c.sync_headers_wait)),
		]
	}

	/// What is told, after the configuration, of each option that is
	/// set and is for finding faults only. One that is not set is not
	/// told of. And of a file that the wallet's password is read from,
	/// if others than its owner may read it.
	fn warnings(&self) -> Vec<String> {
		let set = [
			("--debug", self.config.debug),
			("--verbose-request-log", self.config.verbose_request_log),
			// A node with no proofs checks nothing of a block but
			// that it is what its header says: whether its
			// transactions were signed, and held to the rules, is
			// its proof's to show.
			("--no-proofs", self.config.no_proofs),
		];
		// And those of a dev network, none of which is for a network that
		// anybody uses.
		#[cfg(any(test, feature = "dev"))]
		let set: Vec<(&str, bool)> = set
			.into_iter()
			.chain(crate::dev::FLAGS.map(|flag| (flag, self.config.dev.has(flag))))
			.collect();
		let warning = |flag: &str| {
			format!(
				"{}: {} set. Must not be set in a production environment.",
				WARNING, flag
			)
		};
		let set = set.iter().filter(|(_, set)| *set);
		let mut warnings: Vec<String> = set.map(|(flag, _)| warning(flag)).collect();
		// And a file with the wallet's password in it that others on
		// the machine may read.
		let file = self.config.password_file.as_ref();
		if let Some(file) = file.filter(|file| crate::platform::read_by_others(file)) {
			warnings.push(format!(
				"{}: the password file '{}' can be read by other users: \
				 it should be its owner's alone (mode 600).",
				WARNING,
				file.display()
			));
		}
		warnings
	}

	/// Writes the configuration to `log` and to the standard error, a
	/// setting to a line, with the values in one column.
	fn log_config(&self, log: &mut MainLog, id: &Id, known: usize) {
		let settings = self.settings(id, known);
		// The longest name and its colon set where the values begin.
		let width = settings
			.iter()
			.map(|(name, _)| name.len())
			.max()
			.unwrap_or(0)
			+ 1;
		for (name, value) in &settings {
			let name = format!("{}:", name);
			log.log_all(&format!("{:<width$} {}", name, value));
		}
		// The warnings are as they are, with no time before them. The
		// log has them plain: only the standard error has the colour.
		let colour = coloured(
			std::env::var_os("NO_COLOR"),
			std::io::stderr().is_terminal(),
		);
		for warning in self.warnings() {
			log.log_no_header(&warning);
			logger::to_stderr(&format!("{}\n", painted(&warning, colour)));
		}
	}

	/// The configuration this server runs by.
	pub fn config(&self) -> &NodeConfig {
		&self.config
	}

	/// The directory a log goes in when the configuration gives it no path.
	pub fn logs_path(&self) -> &Path {
		&self.logs_path
	}

	/// The directory that what the node keeps goes in.
	pub fn data_path(&self) -> &Path {
		&self.data_path
	}
}

/// What a warning begins with.
const WARNING: &str = "WARNING";

/// Whether what is written to the standard error is to have colour:
/// not where the environment has `NO_COLOR`, which is `no_color`, set to
/// anything, and not where the standard error is not a terminal, as
/// when it goes to a file.
fn coloured(no_color: Option<std::ffi::OsString>, terminal: bool) -> bool {
	terminal && no_color.is_none_or(|set| set.is_empty())
}

/// The warning `warning` as the standard error has it: with what it
/// begins with in red, where `colour` is set.
fn painted(warning: &str, colour: bool) -> String {
	match warning.strip_prefix(WARNING) {
		Some(rest) if colour => format!("\x1b[31m{}\x1b[0m{}", WARNING, rest),
		_ => String::from(warning),
	}
}

/// What the thread that writes does: puts in the store and the state,
/// `kept`, what the other threads send it, for as long as there are
/// threads to send. All that is waiting when it looks is written in one
/// transaction of the store, and then what is of the state is done to the
/// state: so that the store has every header and block that the state is
/// after before the state is. It does not look again until `every` has
/// gone by: what is to be written meanwhile waits, and is written
/// together. It returns before there are no more threads to send only on
/// an error. `tell` is told when there was no room for something to wait,
/// and for how many.
///
/// And it takes out of the store the blocks that are more than `keep`
/// under the last, if that is not none, once their headers are settled
/// ([`chain::prune`]): some each time that it writes, until it has come
/// to where the chain is, and then as the chain goes on. `tell` is told
/// when it begins on many, and when it is done with them.
fn write(
	(mut store, mut kept): (Store, Kept<FileBackend>),
	updates: Queue,
	(every, keep): (Duration, u32),
	mut tell: impl FnMut(String),
) -> Result<(), Error> {
	let mut from = Instant::now();
	// How far the chain has come, and how many of its headers are
	// settled: which says what blocks are kept no longer.
	let (mut height, mut settled) = (kept.state().tip().0, chain::settled_count(&store));
	let mut many = false;
	// The number of the last change to the state that the state has,
	// of those that this chain has made since it was read.
	let mut seq = 0;
	while let Some((waiting, dropped)) = updates.take(from) {
		if dropped > 0 {
			tell(store_full_line(dropped));
		}
		let mut txn = store.begin();
		for update in waiting {
			match update {
				Update::Peer(addr, peer) => peers::save(&mut txn, &addr, &peer)?,
				Update::Forget(addr) => peers::forget(&mut txn, &addr)?,
				Update::Anchors(anchors) => peers::save_anchors(&mut txn, &anchors)?,
			}
		}
		// And what is to be kept of the chain, with it: of the state,
		// after.
		let kept_now = updates.kept();
		let any = !kept_now.is_empty();
		let mut state = Vec::new();
		for keep in kept_now {
			match keep {
				Keep::Header(header) => chain::save_header(&mut txn, &header)?,
				Keep::Body(id, bytes) => chain::save_encoded(&mut txn, &id, &bytes)?,
				Keep::Forget(id) => chain::forget_body(&mut txn, &id)?,
				Keep::Leaves(id, leaves) => auxiliary::save(&mut txn, &id, &leaves)?,
				Keep::OwnLeaves(leaves) => auxiliary::save_own(&mut txn, &leaves)?,
				Keep::File(hash, bytes) => consensus::save(&mut txn, &hash, &bytes)?,
				Keep::Unfile(hash) => consensus::forget(&mut txn, &hash)?,
				Keep::Settled(told, untold) => {
					chain::save_settled(&mut txn, (&told, untold))?;
					settled = chain::settled_after(settled, (&told, untold));
				}
				Keep::State(change) => {
					(seq, height) = (change.seq, change.height);
					// (The headers that it tells of as settled are the
					// store's: there before the state is kept.)
					let told = (&change.settled[..], change.unsettled);
					chain::save_settled(&mut txn, told)?;
					settled = chain::settled_after(settled, told);
					state.push(Keep::State(change));
				}
				keep @ (Keep::Want(..) | Keep::Piece(..) | Keep::Names(..) | Keep::Unstage) => {
					state.push(keep)
				}
			}
		}
		txn.commit()?;
		kept.keep(state)?;
		// The blocks that are kept no longer, after what was to be
		// written: a few times as many as are taken out at once, and
		// the rest the next time, so that what is to be written does
		// not wait long on them.
		let upto = match keep {
			0 => 0,
			_ => settled.min(height.saturating_sub(keep)),
		};
		for _ in 0..PRUNES {
			let mut txn = store.begin();
			let (was, now) = chain::prune(&mut txn, upto, chain::PRUNED_AT_ONCE)?;
			if now == was {
				break;
			}
			txn.commit()?;
			let left = upto.saturating_sub(now);
			if left > 0 && !many {
				many = true;
				tell(pruning_line(upto, upto - was));
			}
			if left == 0 && many {
				many = false;
				tell(pruned_line(upto));
			}
		}
		// Whoever has the chain is told that the store and the state have
		// it: what it had in mind of that, it reads from there now.
		// And where nothing of the chain was written, of the store alone:
		// so that nothing reads it as an earlier commit left it.
		match any {
			true => {
				let written = (Stored::of(&store), kept.snapshot(), seq);
				updates.wrote(written, kept.coming());
			}
			false => updates.wrote_store(Stored::of(&store)),
		}
		from = Instant::now() + every;
	}
	Ok(())
}

/// The datagram that came, when `received` is what the socket gave to a
/// thread that waited on it: how long it is, and where it is from. There
/// is none where the wait ended with nothing that is a fault of the
/// socket, and is to be begun again.
fn came(received: io::Result<(usize, SocketAddr)>) -> Result<Option<(usize, SocketAddr)>, Error> {
	match received {
		Ok(received) => Ok(Some(received)),
		// Some systems tell here of a datagram that was sent and found
		// nobody there to take it, or no way to its host or network, or
		// that died on its way, its time to live spent (Windows gives
		// that as WSAENETRESET, 10052, of no kind that the standard
		// library names; no other system has an error of that number).
		// Whoever the node sends to can have it told, as often as he
		// will. It is no fault of the socket, which goes on as before.
		Err(err)
			if matches!(
				err.kind(),
				ErrorKind::ConnectionReset
					| ErrorKind::HostUnreachable
					| ErrorKind::NetworkUnreachable
			) || err.raw_os_error() == Some(10052) =>
		{
			Ok(None)
		}
		// Or of what the system lacks for a moment, the network or the
		// memory to hand a datagram over with: the socket is as it was,
		// and is waited on again when a little time is past (and not at
		// once, which would be to spin while the moment lasts).
		Err(err) if matches!(err.kind(), ErrorKind::NetworkDown | ErrorKind::OutOfMemory) => {
			thread::sleep(Duration::from_millis(10));
			Ok(None)
		}
		// And a wait that the system broke off, for something else that
		// it had to tell the process of, is begun again.
		Err(err) if err.kind() == ErrorKind::Interrupted => Ok(None),
		// And one that waited as long as it is to, with nothing come: so
		// that the thread looks whether the node is to stop.
		Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(None),
		Err(err) => Err(err.into()),
	}
}

/// What a thread has to take datagrams from the socket and to send them.
struct Listener {
	/// What the thread is called in the main log.
	name: String,
	/// The number of the thread, as the request log has it.
	thread: usize,
	socket: Arc<UdpSocket>,
	peers: Arc<Peers>,
	/// Where what is to be put in the store is sent.
	updates: Updates,
	/// Where each request is handed to be logged when it is done with.
	requests: Requests,
	/// Where what the thread does is counted.
	stats: Arc<Stats>,
	main_log: MainLog,
	/// How long it is since a peer was seen when it is forgotten: what
	/// is told of one that is.
	peer_max_age: u64,
	/// Whether each datagram that is received or sent is logged in the
	/// main log, and so on the standard error.
	debug: bool,
	/// The chain: none, where a thread is made that has nothing to do
	/// with it.
	chain: Option<Shared>,
	/// The wallet: none, for a node that has none.
	wallet: Option<Purse>,
	/// The blocks that were last asked for, as they are sent.
	served: Arc<Served>,
	/// Whether someone is at the prompt, to be told of what comes of
	/// the wallet.
	aloud: Arc<AtomicBool>,
	/// Where the parts that peers ask for wait their turn to be sent
	/// ([`crate::serve`]): none, where each is sent as it is made.
	serving: Option<Arc<Serving>>,
	/// Whether the node is to stop: each thread that runs for ever looks,
	/// and ends, letting go of all it holds ([`Server::quit`]).
	quit: Arc<AtomicBool>,
	/// What wakes the thread that keeps the time.
	timer: Arc<Timer>,
}

/// The parts that wait to be sent ([`Serve`]): the thread that keeps
/// the time sends them, and is woken when more come ([`Timer`]).
pub(crate) struct Serving {
	serve: Mutex<Serve>,
}

impl Listener {
	/// Waits on the socket for ever, and takes each datagram that comes.
	/// It returns only on an error, which it tells of first: it is
	/// here that it is known what could not be done.
	fn receive(mut self) -> Result<(), Error> {
		let mut datagram = [0u8; 65_535];
		loop {
			if self.quit.load(Ordering::Relaxed) {
				return Ok(());
			}
			if let Err(err) = self.receive_one(&mut datagram) {
				let what = format!("{}: cannot receive", self.name);
				return Err(self.main_log.failed(&what, err));
			}
		}
	}

	/// Waits on the socket for one datagram, which is read into
	/// `datagram`, does what the message in it calls for, and hands the
	/// request that it was to the request log.
	fn receive_one(&mut self, datagram: &mut [u8]) -> Result<(), Error> {
		let Some((len, from)) = came(self.socket.recv_from(datagram))? else {
			return Ok(());
		};
		// (What woke it may be what a node that is to stop sends each
		// of its threads, to have it look: which is nothing to take.)
		if self.quit.load(Ordering::Relaxed) {
			return Ok(());
		}
		self.stats.packet();
		let from = message::canonical(from);
		let mut request = Request::new(self.thread, from, len);
		self.take(&mut request, &datagram[..len]);
		request.done();
		self.timer.asked();
		// A part of what the node is fetching is a datagram and no
		// more: the request is the thing that it is a part of, which is
		// counted and logged when its last part comes.
		if !request.counts() {
			return Ok(());
		}
		// The bytes are copied only where the log is to have them, and
		// after the time that the request took is taken: of a datagram
		// that is the request, and not of the last part of one.
		if self.requests.is_verbose() && !request.part {
			request.data = Some(datagram[..len].to_vec());
		}
		// Counted whether or not there is room for it to be logged.
		self.stats.request(request.elapsed);
		self.requests.log(request);
		Ok(())
	}

	/// Does what the datagram `bytes` calls for, and notes on `request`,
	/// which is the request for it, what it was and what was done.
	fn take(&mut self, request: &mut Request, bytes: &[u8]) {
		let from = request.from;
		let message = match Message::decode(bytes) {
			Ok(message) => message,
			Err(why) => {
				request.kind = Err(why);
				let bytes = display::commas(bytes.len() as u64);
				self.log_debug(|| format!("{} bytes from {}: not a message: {}", bytes, from, why));
				return;
			}
		};
		request.kind = Ok(message.name());
		self.log_debug(|| format!("{} from {}", message.name(), from));
		let now = time::now();
		// A message of the chain is heard from a peer that echoes a
		// cookie, and from no other: and is the chain's to take.
		if let Some(echo) = message.chain_echo().copied() {
			let heard = self.peers.hears(&from, &echo, now);
			let Some(shared) = self.chain.clone().filter(|_| heard) else {
				self.log_debug(|| format!("{} from {} not heard", message.name(), from));
				return;
			};
			request.heard = true;
			// A part, heard, is of what the node is fetching, or of what
			// it was and is no longer.
			request.part = matches!(message, Message::Part { .. });
			let reachable = self.peers.reachable();
			// The parts of a block are given with the chain held for
			// no longer than it takes to find where the block is.
			// And so are the outputs as they were after a block, of
			// which only what takes the later blocks back is copied
			// out with the chain held.
			let message = match message {
				Message::GetObject {
					kind,
					id,
					tag,
					runs,
					..
				} => {
					if let Some(kind) = sync::Object::of_code(kind) {
						self.object_parts(
							&shared,
							&reachable,
							from,
							kind,
							(&id, tag, &runs),
							request,
						);
					}
					return;
				}
				Message::GetParts { id, tag, runs, .. } => {
					self.parts(&shared, &reachable, from, (&id, tag, &runs), request);
					return;
				}
				Message::GetState {
					block,
					piece,
					tag,
					runs,
					..
				} => {
					let asked = (&block, piece, tag, &runs[..]);
					self.state(&shared, &reachable, from, asked, request);
					return;
				}
				// And the leaves of a block are given, and taken, by
				// themselves: the chain holds to nothing of them.
				Message::GetLeaves { id, .. } => {
					self.give_leaves(&shared, &reachable, from, &id, request);
					return;
				}
				Message::Leaves { id, leaves, .. } => {
					self.take_leaves(&shared, from, &id, &leaves);
					return;
				}
				// And what wallets say through the node, which is the
				// relay's and the wallet's.
				message @ (Message::Session { .. }
				| Message::SessionState { .. }
				| Message::GetAnnounce { .. }
				| Message::Announce { .. }
				| Message::Offer { .. }
				| Message::Notice { .. }) => {
					self.wallets(&shared, &reachable, from, message, request);
					return;
				}
				// And the steps of ways through it, or of its own.
				message @ (Message::Step { .. } | Message::Carry { .. }) => {
					self.ways(&shared, &reachable, from, message);
					return;
				}
				// The headers that are asked for are read with the chain
				// held, and sent at the node's pace: so they are not read
				// where they would not be sent, there being no room for
				// them, as the parts of a block are not. The peer asks
				// again, as for what was lost.
				Message::GetHeaders { .. } if !self.takes(&from, HEADERS_TAG) => {
					self.log_debug(|| format!("GET_HEADERS of {} not read: too much waits", from));
					return;
				}
				message => message,
			};
			// The work of headers is done before the chain is taken.
			let done = self.work(&shared, &from, &message);
			#[cfg(any(test, feature = "dev"))]
			let (was, began) = (self.height_now(), Instant::now());
			let (outcome, begun, unverified, tip, (wallets, events)) = {
				let mut guard = chained(&shared);
				let relays = guard.onion_relays();
				let Chained {
					chain,
					sync,
					pool,
					consensus,
					relay,
					online,
					routed,
					handshakes,
					aside,
					..
				} = &mut *guard;
				self.rebase(chain);
				self.staged(sync);
				let ids: Vec<Digest> = done.iter().map(|(id, _)| *id).collect();
				chain.worked(done);
				sync.worked(ids);
				let mut outcome = sync.handle(chain, pool, &reachable, from, message, now);
				// A consensus file that came whole is held; a step of a way
				// is the way's; and what wallets say through the node is
				// the relay's and the wallet's.
				let (mut outs, mut acts, mut moved, mut events) =
					(Vec::new(), Vec::new(), Vec::new(), Vec::new());
				for came in outcome.objects.drain(..) {
					if came.0 == Object::File {
						consensus.came(&came.1, came.2);
						continue;
					}
					if came.0 == Object::Step {
						let (_, hash, bytes, from) = came;
						if let Some(step) = routed.fetched(from, &hash, &bytes) {
							let listed =
								|addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
							let mut random = chance;
							let mut ctx = Ctx {
								handshakes: handshakes.as_ref(),
								listed: &listed,
								chance: &mut random,
							};
							moved.extend(routed.step(&mut ctx, from, step, bytes, now));
						}
						continue;
					}
					// (An announcement's signatures are checked with the
					// chain let go of, and it comes again then.)
					let unchecked = match came.0 {
						Object::Announce => subname::unchecked(&came.2),
						_ => Vec::new(),
					};
					if !unchecked.is_empty() {
						let checks = unchecked.into_iter().map(Todo::Check).collect();
						aside.push((Aside::Came(came), checks));
						continue;
					}
					let values =
						|name: &Name| chain.names().record(name).map(|record| record.value);
					let (kind, id, of) = (came.0, came.1, came.3);
					let (out, act, more) = came_whole((relay, online), came, &values, now);
					if relay.is_some() && kind == Object::Sealed {
						self.log_debug(|| {
							let (id, done) = (display::hex(&id[..4]), acted(&act));
							format!("relay: {} came of {}: {}", id, of, done)
						});
					}
					outs.extend(out);
					acts.extend(act);
					events.extend(more);
				}
				let values = |name: &Name| chain.names().record(name).map(|record| record.value);
				let through = Through {
					sync,
					relay,
					online,
					routed,
					handshakes,
					aside,
					relays: &relays,
					values: &values,
				};
				let (said, more) = said(through, &reachable, (outs, acts), moved, now);
				events.extend(more);
				// What is to be kept is asked for before another
				// thread has the chain: so that it is kept in the
				// order that the chain came to it.
				let begun = self.keep(&mut outcome);
				// A transaction that has come whole is held to the
				// rules with the chain let go: by the chain's last
				// block as it is copied out here.
				let tip = Some(()).filter(|()| !outcome.loose.is_empty());
				let tip = tip.map(|()| chain.tip());
				let gathered = sync.take_wholes();
				(
					(outcome, gathered),
					begun,
					chain.unverified(),
					tip,
					(said, events),
				)
			};
			let (mut outcome, gathered) = outcome;
			let mut unverified = unverified;
			#[cfg(any(test, feature = "dev"))]
			self.told_applied(&outcome, (was, begun), began);
			self.tell_begun(begun);
			for (to, message) in &wallets {
				self.send(*to, message);
			}
			self.wallet_events(&shared, &reachable, events);
			let loose = std::mem::take(&mut outcome.loose);
			request.whole = outcome.whole.take();
			// A block whose last part came: put together, held to its
			// hash and read with the chain let go, which is long of a
			// full block, and taken then.
			for gathered in gathered {
				let read = gathered.read();
				let (mut taken, begun) = {
					let mut guard = chained(&shared);
					let Chained { chain, sync, .. } = &mut *guard;
					self.rebase(chain);
					self.staged(sync);
					let mut taken = sync.whole(chain, &reachable, read, now);
					let begun = self.keep(&mut taken);
					unverified.extend(chain.unverified());
					(taken, begun)
				};
				#[cfg(any(test, feature = "dev"))]
				self.told_applied(&taken, (was, begun), began);
				self.tell_begun(begun);
				request.whole = taken.whole.take();
				self.follow(None, taken, &reachable, now);
			}
			self.follow(Some(request), outcome, &reachable, now);
			for (transaction, peer) in loose {
				let Some(tip) = &tip else {
					break;
				};
				// (Not one that the pool would not take whether it held or
				// not, as one that pays too little: whether it holds is most
				// of the work, and a peer would else have it done for
				// nothing, and as often as it liked. One that it has no room
				// for is told of, as it is when that is found after.)
				// (So many of those it has no room for are told of a minute,
				// as a peer may send any number that are never checked:
				// [`pool::Pool::tell_full`].)
				let (would, untold) = {
					let pool = &mut chained(&shared).pool;
					let would = pool.would_take(&transaction, now / 1000);
					let full = would == Err(pool::Unwanted::Full);
					(would, full.then(|| pool.tell_full(now / 1000)).flatten())
				};
				if would.is_err() {
					if let Some(untold) = untold {
						let id = display::hex(&transaction.id()[..8]);
						let others = match untold {
							0 => String::new(),
							untold => format!(" ({} more not told of)", untold),
						};
						let told = format!(
							"Transaction {} from {} not taken: the pool has no room for it{}",
							id, peer, others
						);
						self.main_log.log(&told);
					}
					continue;
				}
				let state = (tip.outputs(), tip.names());
				let holds = pool::holds(&transaction, state, tip.height() + 1);
				// One that is no transaction of anyone's: signed by none
				// of its keys, or paying out more than it takes in.
				if holds.as_ref().is_err_and(condemns_transaction) {
					self.strike(&peer, now);
				}
				let held = holds.is_ok();
				let (outcome, untold) = {
					let mut guard = chained(&shared);
					let Chained {
						chain, sync, pool, ..
					} = &mut *guard;
					let checked = Some((tip.best(), held));
					let seconds = now / 1000;
					let outcome = sync.loosed(
						chain,
						pool,
						&reachable,
						(transaction, peer),
						(checked, seconds),
					);
					let untold: Vec<Option<u64>> = (outcome.crowded.iter())
						.map(|_| pool.tell_full(seconds))
						.collect();
					(outcome, untold)
				};
				// One that is in the pool is told of; and one that the
				// pool had no room for.
				for id in &outcome.pooled {
					let id = display::hex(&id[..8]);
					let told = format!("Transaction {} taken from {}", id, peer);
					self.main_log.log(&told);
				}
				for (id, untold) in outcome.crowded.iter().zip(untold) {
					let Some(untold) = untold else {
						continue;
					};
					let id = display::hex(&id[..8]);
					let others = match untold {
						0 => String::new(),
						untold => format!(" ({} more not told of)", untold),
					};
					let told = format!(
						"Transaction {} from {} not taken: the pool has no room for it{}",
						id, peer, others
					);
					self.main_log.log(&told);
				}
				self.follow(None, outcome, &reachable, now);
			}
			// And the proofs of blocks that have come are checked
			// after it is let go.
			self.verify(&shared, unverified, &reachable, now);
			return;
		}
		request.heard = self.peers.expects(&from, &message, now);
		let outcome = self.peers.handle(from, message, now);
		self.act(request, outcome);
	}

	/// Does what `outcome` says is to be done about the chain: what is
	/// to be kept is handed to the thread that writes, what is to be
	/// sent is sent, and noted on `request` if it was sent on account
	/// of one, and if the chain that is kept to is another than it
	/// was, the peers are told of it. `reachable` are the peers that
	/// can be told.
	/// Sets the chain over the store as it was last written, if it has
	/// been written since this was last done: what the chain had in
	/// mind that the store now has is let go, and read from there. It
	/// is done by whoever has the chain, before it does anything with
	/// it.
	fn rebase(&self, chain: &mut Chain) {
		if let Some((stored, state, seq)) = self.updates.stored() {
			chain.rebase((state.clone(), state), stored, seq);
		}
		if let Some(stored) = self.updates.restored() {
			chain.reread(stored);
		}
	}

	/// Says in the main log that the chain was begun from the proof of
	/// the block of the header `begun`, if it was.
	fn tell_begun(&mut self, begun: Option<Digest>) {
		if let Some(id) = begun {
			let told = format!(
				"Chain begun from the proof of block {}",
				display::hex(&id[..8])
			);
			self.main_log.log(&told);
		}
	}

	/// Tells `sync` of what has come of a state that is coming, if one
	/// is: so that the chain begins from it when all of it is there.
	fn staged(&self, sync: &mut Sync) {
		let coming = Some(()).filter(|()| sync.stages());
		if let Some((coming, done)) = coming.and_then(|()| self.updates.coming()) {
			sync.staged(coming, done);
		}
	}

	/// Asks for what `outcome` says is to be kept of the chain to be
	/// put in the store, and leaves it with none of that. It is done
	/// by whoever has the chain, while it has it. The block that the
	/// chain was begun from by a proof is given, if it was.
	fn keep(&mut self, outcome: &mut sync::Outcome) -> Option<Digest> {
		let mut begun = None;
		for keep in outcome.keep.drain(..) {
			if let Keep::State(change) = &keep {
				begun = begun.or(change.anew.then_some(change.to));
			}
			// A block that did not hold, which was given while its proof
			// was checked, is given no more.
			if let Keep::Forget(id) = &keep {
				self.served.forget(id);
			}
			self.updates.keep(keep);
		}
		begun
	}

	/// The work of the headers that `message` has, if it has any that
	/// are worth it ([`Chain::unworked`]): done here, with the chain
	/// held only to ask which they are. Some milliseconds each.
	fn work(
		&self,
		shared: &Shared,
		peer: &SocketAddr,
		message: &Message,
	) -> Vec<(Digest, Option<Digest>)> {
		// Headers that were asked for come one message behind
		// another, and each is taken by a thread of its own: those
		// of a later message are worth their work though the header
		// before them is not known yet.
		let (headers, asked) = match message {
			Message::Tip { header, .. } => (std::slice::from_ref(header), None),
			Message::Headers { headers, from, .. } => (&headers[..], Some(*from)),
			_ => return Vec::new(),
		};
		let (worth, work) = {
			let mut guard = chained(shared);
			// (None of a chain that is being weighed by what its headers
			// claim, or is being kept after its work was done.)
			if asked.is_some() && !guard.sync.works(peer) {
				return Vec::new();
			}
			let expected = asked.is_some_and(|first| guard.sync.expects(peer, first));
			// Each header's work is done once, by whichever thread has
			// it first, however many peers send it.
			let worth = guard.chain.unworked(headers, expected, time::now() / 1000);
			let worth = guard.sync.claim(worth);
			(worth, guard.chain.network().work)
		};
		let done = |header: &Header| (header.id(), header.worked(&work));
		worth.iter().map(done).collect()
	}

	/// Checks the proofs of `blocks`, which the chain has waiting for
	/// that ([`Chain::unverified`]), and the signatures of their
	/// transactions: each with the chain let go, and then tells the
	/// chain what came of it, and does what follows.
	fn verify(
		&mut self,
		shared: &Shared,
		blocks: Vec<Unverified>,
		reachable: &[(SocketAddr, Cookie)],
		now: u64,
	) {
		for (id, header, body, proof) in blocks {
			// The proof: which stands for the signatures of the
			// block's transactions, and for all else of them.
			let (proofs, tip) = {
				let mut guard = chained(shared);
				self.rebase(&mut guard.chain);
				// The chain's last block, copied out, if this is the
				// block after it.
				let chain = &guard.chain;
				let after = header.before == chain.best();
				(chain.proofs(), after.then(|| chain.tip()))
			};
			let held = proofs.and_then(|proofs| proofs.verify(&header, &proof));
			// It holds: the block is given to whoever asks for it, and the
			// peers told of it, while it is applied ([`Sync::proven`]).
			if held == Some(true) {
				let outcome = {
					let mut guard = chained(shared);
					let Chained { chain, sync, .. } = &mut *guard;
					sync.proven(chain, reachable, (&id, &proof))
				};
				self.follow(None, outcome, reachable, now);
			}
			// And the block is applied, to that copy: the tree gone
			// through for every output that it spends and makes,
			// which for a full block is long. The chain takes what
			// that comes to for its own, if it is still where it
			// was: or applies the block itself, as it does one that
			// is not the block after its last.
			let tip = tip.filter(|_| held == Some(true));
			let ahead = tip.and_then(|tip| tip.ahead(&header, &body));
			let (outcome, begun) = {
				let mut guard = chained(shared);
				let Chained { chain, sync, .. } = &mut *guard;
				self.rebase(chain);
				self.staged(sync);
				if let Some(ahead) = ahead {
					chain.ahead(ahead);
				}
				let mut outcome = sync.verified(chain, reachable, (&id, &proof), held, now);
				let begun = self.keep(&mut outcome);
				(outcome, begun)
			};
			self.tell_begun(begun);
			self.follow(None, outcome, reachable, now);
		}
	}

	/// The parts that the peer at `from` asks for of what is known by its
	/// hash `id` as one of the kind `kind` ([`sync::Object`]): a consensus
	/// file, an announcement or a sealed message, or a step told of to
	/// that peer. Nothing, if what the node has by that hash is not of
	/// that kind: a miner may vote for any hash as a file's, as a block's
	/// id, and a peer that asks for it as a file is not to be given the
	/// block, and hold that against the node.
	fn object_parts(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		kind: sync::Object,
		(id, tag, runs): (&Digest, u64, &[Run]),
		request: &mut Request,
	) -> Option<()> {
		let echo = sync::echo(reachable, &from)?;
		let now = time::now();
		let read = |this: &Self| {
			let forgotten;
			// (Whether it is the wallet's own, which is given to one node
			// alone and so is not kept for whoever asks next.)
			let mut own_only = false;
			let bytes = {
				let mut guard = chained(shared);
				forgotten = this.served.forgotten();
				match kind {
					// Not kept to be given again, being of that node alone.
					sync::Object::Step => {
						let step = guard.routed.object(&from, id)?;
						return (kind.hash(&step) == *id).then_some(Read {
							bytes: step,
							least: 0,
							kept: None,
						});
					}
					sync::Object::File => guard.consensus.file(&guard.chain, id)?,
					sync::Object::Announce | sync::Object::Sealed => {
						let relayed = guard.relay.as_ref().and_then(|relay| relay.object(id));
						let by_ways = guard.by_ways();
						let own = || {
							own_only = true;
							guard.online.as_ref()?.object_for(id, &from, by_ways)
						};
						relayed.or_else(own)?.to_vec()
					}
				}
			};
			(kind.hash(&bytes) == *id).then_some(Read {
				bytes: Arc::new(bytes),
				least: 0,
				kept: (!own_only).then_some((Kind::Other, forgotten)),
			})
		};
		// (Kept by the kind and the hash together: what is kept by the
		// hash alone, as a block, is not given for one of another kind.)
		let key = crate::blake3::hash(&[&[kind.code()][..], &id[..]].concat());
		let (check, bytes) = self.whole((from, tag, now), &key, "GETOBJECT", read)?;
		self.send_parts((from, echo), (tag, check), &bytes, runs, request);
		Some(())
	}

	/// The parts that the peer at `from` asks for of what is known by
	/// `id`, a block or a transaction of the pool: as messages to
	/// send it. The bytes are those that were made for whoever asked
	/// last, if they are kept still. If not, the chain is held for as
	/// long as it takes to find where the block is, and it is read
	/// and hashed with the chain let go.
	fn parts(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		(id, tag, runs): (&Digest, u64, &[Run]),
		request: &mut Request,
	) -> Option<()> {
		let echo = sync::echo(reachable, &from)?;
		let now = time::now();
		let read = |this: &Self| {
			// (What was forgotten so far, as of the chain that it is read
			// from: [`Served::put`].)
			let forgotten;
			let held = {
				let guard = chained(shared);
				forgotten = this.served.forgotten();
				// A block, as the chain has it, is kept apart from the rest.
				// (What is known by a hash of another kind is asked for by
				// GET_OBJECT: [`Server::object_parts`].)
				let block = guard.chain.held(id).map(|held| (held, Kind::Block));
				// (Not one that is withheld, which the pool may have all
				// the same: [`sync::Sync::withheld`].)
				let loose = || {
					let transaction = guard
						.pool
						.get(id)
						.filter(|_| !guard.sync.withheld.contains(id))?;
					let bytes = body::encode(std::slice::from_ref(transaction));
					Some((Held::Bytes(bytes), Kind::Other))
				};
				block.or_else(loose)
			};
			let (held, kind) = held?;
			let bytes = match held {
				Held::Bytes(bytes) => bytes,
				Held::Kept(blocks) => blocks.block(id)?,
			};
			Some(Read {
				bytes: Arc::new(bytes),
				least: 0,
				kept: Some((kind, forgotten)),
			})
		};
		let (check, bytes) = self.whole((from, tag, now), id, "GETPARTS", read)?;
		self.send_parts((from, echo), (tag, check), &bytes, runs, request);
		Some(())
	}

	/// Whether what is sent to `to` at its pace under the tag `tag` would
	/// be taken to wait its turn now ([`Serve::takes`]): so that nothing
	/// is read or made for a peer that would not be sent. Where the node
	/// has no pace, all is.
	fn takes(&self, to: &SocketAddr, tag: u64) -> bool {
		let takes = |serving: &Arc<Serving>| {
			let serve = serving.serve.lock().unwrap_or_else(PoisonError::into_inner);
			serve.takes(to, tag)
		};
		self.serving.as_ref().is_none_or(takes)
	}

	/// What is known by `id`, to be given in parts to the peer at `from`
	/// under the tag `tag`, at `now`: as it is kept, if it is. If not,
	/// as `read` reads it, which is then kept as it says, and counted
	/// against `from`'s host as read ([`Served::read`]): but only where
	/// that host has not had too much read for it of late, more than it
	/// was sent ([`Served::sent`]), and there is room for what it asks to
	/// be sent. Else nothing is read, and it
	/// asks again. Everything that is given in parts and is not kept
	/// comes by this, of whatever kind it is: so that none is read for a
	/// peer without being held to that. `name` is what asked for it, for
	/// the log.
	fn whole(
		&mut self,
		(from, tag, now): (SocketAddr, u64, u64),
		id: &Digest,
		name: &str,
		read: impl FnOnce(&Self) -> Option<Read>,
	) -> Option<Whole> {
		if let Some(whole) = self.served.get(id) {
			return Some(whole);
		}
		// (Which of them held it is said: the one is the node's pace, the
		// other what was read for the host and not sent it.)
		if !self.takes(&from, tag) {
			self.log_debug(|| format!("{} of {} not read: too much waits", name, from));
			return None;
		}
		if !self.served.may_read(&from, now) {
			self.log_debug(|| format!("{} of {} not read: too much was read", name, from));
			return None;
		}
		let Read { bytes, least, kept } = read(self)?;
		self.served.read(&from, bytes.len().max(least), now);
		Some(match kept {
			Some((kind, forgotten)) => self.served.put_as(kind, *id, bytes, forgotten),
			None => (sync::check_of(&bytes), bytes),
		})
	}

	/// Sends the peer at `to`, whose echo is `echo`, the parts of
	/// `bytes` that `runs` ask for, each a PART of the tag `tag` and
	/// the check `check`. Each is written into the one buffer, from
	/// the bytes as they are: a block is hundreds of them, and none is
	/// made a message first. They are sent at the node's pace, each in
	/// its turn ([`crate::serve`]), where the node has one: a peer may
	/// ask in a datagram for what is thousands of times as long, and as
	/// often as it likes. What is sent, or waits to be, is noted on
	/// `request`: and is made up for of what was read for `to`'s host
	/// ([`Served::sent`]).
	fn send_parts(
		&mut self,
		to: (SocketAddr, Cookie),
		check: (u64, Check),
		bytes: &[u8],
		runs: &[Run],
		request: &mut Request,
	) {
		let given = self.offer_parts(to, check, bytes, runs, request);
		self.served.sent(&to.0, given, time::now());
	}

	/// The same: and how many bytes of the parts were sent, or wait to
	/// be, of those that did not wait already.
	fn offer_parts(
		&mut self,
		(to, echo): (SocketAddr, Cookie),
		(tag, check): (u64, Check),
		bytes: &[u8],
		runs: &[Run],
		request: &mut Request,
	) -> usize {
		let length = bytes.len() as u32;
		let mut given = 0;
		let mut datagram = Vec::with_capacity(message::PART_LEN + 64);
		// No more parts are gone through than the thing has, however the
		// runs asked for go over each other: so one datagram makes no more
		// work than the thing is long.
		let mut tried = 0;
		for (first, count) in runs {
			for index in *first..first.saturating_add(*count) {
				let part = message::part_len(length, index);
				if part == 0 {
					break;
				}
				tried += 1;
				if tried > message::parts(length) {
					return given;
				}
				let at = usize::from(index) * message::PART_LEN;
				let of = &bytes[at..at + part];
				// Each waits its turn ([`crate::serve`]), as any part does
				// that a peer asked for: or is not sent, if too much waits,
				// and then none of the rest is either. One that waits already
				// is not made again.
				if let Some(serving) = &self.serving {
					let key = (to, check, index, tag >> 16);
					let mut serve = serving.serve.lock().unwrap_or_else(PoisonError::into_inner);
					if serve.waits(&key) {
						continue;
					}
					Message::part_into(&mut datagram, &echo, (tag, &check), (length, index), of);
					let taken = serve.offer_part(to, tag, key, datagram.clone());
					drop(serve);
					if !taken {
						self.log_debug(|| format!("PART to {} not sent: too much waits", to));
						self.timer.waits();
						return given;
					}
					request.replied("PART", datagram.len());
					given += part;
					continue;
				}
				Message::part_into(&mut datagram, &echo, (tag, &check), (length, index), of);
				match self.socket.send_to(&datagram, to) {
					Ok(sent) => {
						self.log_debug(|| format!("PART to {}", to));
						request.replied("PART", sent);
						given += part;
					}
					Err(err) => {
						self.stats.send_error();
						self.log_debug(|| format!("PART to {} not sent: {}", to, err));
					}
				}
			}
		}
		if self.serving.is_some() {
			self.timer.waits();
		}
		given
	}

	/// The parts that the peer at `from` asks for of the roots, or of
	/// a piece, of the outputs and the names as they were after a
	/// block: `asked` is the block, which piece, the tag, and the
	/// runs. The chain is held for as long as it takes to find the
	/// block's height: the piece is made of the state as it was last
	/// written, with it let go ([`Past`]).
	fn state(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		(block, piece, tag, runs): (&Digest, u32, u64, &[Run]),
		request: &mut Request,
	) -> Option<()> {
		let echo = sync::echo(reachable, &from)?;
		let id = match piece {
			message::ROOTS => sync::state_id(block),
			piece => sync::piece_id(block, piece),
		};
		let now = time::now();
		let read = |this: &Self| {
			// (Of a block of the chain that is kept to, and of no other
			// header that is known: none is made of the state after a
			// block that the state was never after.)
			// (And whether it is one that nodes that begin from a proof
			// ask of: [`common_view`].)
			let (height, common) = {
				let guard = chained(shared);
				let height = guard.chain.header(block)?.height;
				(guard.chain.at(height) == Some(*block)).then_some(())?;
				(height, common_view(height, guard.chain.height()))
			};
			// Of the state as it was after that block, if it is the
			// block of that height that the state was after.
			let then = |state: &Arc<Snapshot<FileBackend>>| {
				let past = state.past(height).ok()??;
				(past.tip() == (height, *block)).then_some(past)
			};
			let past = this.updates.past(block, &from, common, then)?;
			let bytes = sync::state_bytes(&past, piece).ok()??;
			// A piece is counted as its bytes, and as no fewer than so
			// many ([`PIECE_LEAST`]): the trie is gone through for all of
			// its positions, those whose outputs were spent too.
			Some(Read {
				bytes: Arc::new(bytes),
				least: PIECE_LEAST,
				kept: Some((Kind::Other, this.served.forgotten())),
			})
		};
		let (check, bytes) = self.whole((from, tag, now), &id, "GETSTATE", read)?;
		self.send_parts((from, echo), (tag, check), &bytes, runs, request);
		Some(())
	}

	/// Sends the peer at `from` the leaves of the block of the header
	/// `id`, if the node has them: noted on `request`.
	fn give_leaves(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		id: &Digest,
		request: &mut Request,
	) -> Option<()> {
		let echo = sync::echo(reachable, &from)?;
		let leaves = {
			let mut guard = chained(shared);
			self.rebase(&mut guard.chain);
			guard.aux.of(&guard.chain, id)?
		};
		let leaves = Message::Leaves {
			echo,
			id: *id,
			leaves: Box::new(leaves),
		};
		let sent = self.send(from, &leaves)?;
		request.replied(leaves.name(), sent);
		Some(())
	}

	/// Takes `leaves`, which the peer at `from` sent as those of the
	/// block of the header `id`: if they were asked of it, and are
	/// those that the header has the root of. They are then kept.
	fn take_leaves(&mut self, shared: &Shared, from: SocketAddr, id: &Digest, leaves: &Leaves) {
		let came = {
			let mut guard = chained(shared);
			let Chained { chain, aux, .. } = &mut *guard;
			self.rebase(chain);
			let came = aux.came(chain, &from, id, leaves);
			if came.is_ok() {
				self.updates.keep(Keep::Leaves(*id, *leaves));
			}
			came
		};
		let block = display::hex(&id[..8]);
		match came {
			Ok(()) => self.log_debug(|| format!("Leaves of block {} taken from {}", block, from)),
			Err(Refused::Unasked) => {
				self.log_debug(|| format!("Leaves of block {} from {}: not asked for", block, from))
			}
			Err(Refused::Wrong) => {
				self.strike(&from, time::now());
				let told = format!(
					"Leaves of block {} from {} are not its header's",
					block, from
				);
				self.main_log.log(&told);
			}
		}
	}

	/// Does what `message`, of what wallets say through the node, calls
	/// for: which is the relay's ([`crate::relay`]), where the node is
	/// one, and the wallet's ([`crate::online`]). What is said back to
	/// `from` is noted on `request`.
	fn wallets(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		message: Message,
		request: &mut Request,
	) {
		let now = time::now();
		let echo = sync::echo(reachable, &from);
		let (back, send, events) = {
			let mut guard = chained(shared);
			let relays = guard.onion_relays();
			let by_ways = guard.by_ways();
			let Chained {
				chain,
				relay,
				online,
				sync,
				routed,
				handshakes,
				aside,
				..
			} = &mut *guard;
			let (mut back, mut outs, mut acts, mut events) =
				(None, Vec::new(), Vec::new(), Vec::new());
			match message {
				// A wallet is here: what is held of it is said back, and
				// its last announcement asked for.
				Message::Session { id, seq, hash, .. } => {
					if let Some(relay) = relay {
						let (held, act) = relay.said(from, (id, seq, hash), now);
						let say = |echo| Message::SessionState {
							echo,
							id,
							seq: held,
						};
						back = echo.map(say);
						acts.extend(act);
					}
				}
				// (Of the wallet's: only of a node that it is reached at
				// from its own address, and none along ways: [`Online::hears`].)
				Message::SessionState { id, seq, .. } => {
					let state = (online.as_mut())
						.filter(|online| online.hears(&from, by_ways))
						.and_then(|online| online.state(from, &id, seq, false));
					events.extend(state);
				}
				Message::GetAnnounce { id, .. } => {
					if let Some(relay) = relay {
						let (hash, length) = relay.announcement(&id).unwrap_or(([0; 32], 0));
						self.log_debug(|| {
							let held = if length == 0 { "none held" } else { "held" };
							let wallet = display::hex(&id[..4]);
							format!(
								"relay: {} asks for the announcement of {}: {}",
								from, wallet, held
							)
						});
						let say = |echo| Message::Announce {
							echo,
							id,
							hash,
							length,
						};
						back = echo.map(say);
					}
				}
				Message::Announce { id, hash, .. } => {
					if let Some(online) = online {
						let (out, more) = online.announced_is(from, &id, &hash, now);
						outs.extend(out);
						events.extend(more);
					}
				}
				// What is offered for this wallet, or in answer to what
				// it sent, is its; anything else is the relay's to pass
				// on, if it is one.
				Message::Offer { to, id, length, .. } => {
					let mine = online
						.as_mut()
						.and_then(|online| online.offered_at(from, &to, &id, (length, by_ways)));
					match (mine, relay.as_mut()) {
						(Some(out), _) => outs.push(out),
						(None, Some(relay)) => {
							let act = relay.offered(from, (to, id, length), now);
							self.log_debug(|| {
								let (id, to) = (display::hex(&id[..4]), display::hex(&to[..4]));
								let done = acted(act.as_slice());
								format!("relay: {} offers {} for {}: {}", from, id, to, done)
							});
							acts.extend(act)
						}
						(None, None) => {}
					}
				}
				Message::Notice { id, what, .. } => {
					if let Some(notice) = Notice::of(what) {
						if let Some(online) = online.as_mut().filter(|_| !by_ways) {
							let (out, more) = online.noticed(from, &id, notice, now);
							outs.extend(out);
							events.extend(more);
						}
						if let Some(relay) = relay {
							let act = relay.noticed(from, &id, notice);
							self.log_debug(|| {
								let (said, done) = (notice.name(), acted(act.as_slice()));
								let id = display::hex(&id[..4]);
								format!("relay: {} says {} was {}: {}", from, id, said, done)
							});
							acts.extend(act);
						}
					}
				}
				_ => {}
			}
			let values = |name: &Name| chain.names().record(name).map(|record| record.value);
			let through = Through {
				sync,
				relay,
				online,
				routed,
				handshakes,
				aside,
				relays: &relays,
				values: &values,
			};
			let (send, more) = said(through, reachable, (outs, acts), Vec::new(), now);
			events.extend(more);
			(back, send, events)
		};
		if let Some(back) = back
			&& let Some(sent) = self.send(from, &back)
		{
			request.replied(back.name(), sent);
		}
		for (to, message) in &send {
			self.send(*to, message);
		}
		self.wallet_events(shared, reachable, events);
	}

	/// Does what a step of a way that came from `from` calls for
	/// ([`crate::routed`]): one that came whole is gone on with, and one
	/// that is told of asked for.
	fn ways(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		message: Message,
	) {
		let now = time::now();
		let (send, events) = {
			let mut guard = chained(shared);
			let relays = guard.onion_relays();
			let Chained {
				chain,
				relay,
				online,
				sync,
				routed,
				handshakes,
				aside,
				..
			} = &mut *guard;
			let (mut moved, mut asked) = (Vec::new(), Vec::new());
			match message {
				Message::Step {
					circuit,
					kind,
					count,
					bytes,
					..
				} => {
					let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
					let mut random = chance;
					let mut ctx = Ctx {
						handshakes: handshakes.as_ref(),
						listed: &listed,
						chance: &mut random,
					};
					moved = routed.step(&mut ctx, from, (circuit, kind, count), bytes, now);
				}
				Message::Carry {
					circuit,
					kind,
					count,
					hash,
					length,
					..
				} if routed.told(from, (circuit, kind, count), (hash, length), now) => {
					asked = sync
						.fetch_object(reachable, (Object::Step, &hash), Some(from), now)
						.send;
				}
				_ => {}
			}
			let values = |name: &Name| chain.names().record(name).map(|record| record.value);
			let through = Through {
				sync,
				relay,
				online,
				routed,
				handshakes,
				aside,
				relays: &relays,
				values: &values,
			};
			let (mut send, events) = said(through, reachable, (Vec::new(), Vec::new()), moved, now);
			send.extend(asked);
			(send, events)
		};
		for (to, message) in &send {
			self.send(*to, message);
		}
		self.wallet_events(shared, reachable, events);
	}

	/// Tells `line` in the main log, and to whoever is at the prompt, if
	/// someone is: above the line being typed ([`terminal::tell`]).
	fn tell(&mut self, line: &str) {
		self.main_log.log(line);
		if self.aloud.load(Ordering::Relaxed) {
			terminal::tell(line, console::PROMPT);
		}
	}

	/// Does what the wallet online says is to be done, or told of: a
	/// slate that came is answered, the answer to one that this wallet
	/// sent finishes the payment, and each is told of
	/// ([`Listener::tell`]). The wallet is taken before the chain, as
	/// wherever both are.
	/// What came and was put by, a signature in it not having been
	/// checked ([`Aside`]): the signatures are checked here, with nothing
	/// held, and each thing then comes again, to whatever it came to, and
	/// finds them checked. Until nothing more is put by.
	fn aside(&mut self, shared: &Shared, reachable: &[(SocketAddr, Cookie)], now: u64) {
		loop {
			let waits = std::mem::take(&mut chained(shared).aside);
			if waits.is_empty() {
				return;
			}
			let mut waits = waits;
			let mut made = Vec::new();
			for todo in waits.iter_mut().flat_map(|(_, todo)| todo.drain(..)) {
				match todo {
					Todo::Check(check) => drop(check.run()),
					Todo::Make(work) => made.push(work.made()),
				}
			}
			let (send, events) = {
				let mut guard = chained(shared);
				let relays = guard.onion_relays();
				let Chained {
					chain,
					online,
					sync,
					relay,
					routed,
					handshakes,
					aside,
					..
				} = &mut *guard;
				let values = |name: &Name| chain.names().record(name).map(|record| record.value);
				let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
				let (mut outs, mut acts, mut moved, mut events) =
					(Vec::new(), Vec::new(), Vec::new(), Vec::new());
				routed.made(made, now);
				for (put_by, _) in waits {
					match put_by {
						Aside::Moved(put_by) => moved.push(put_by),
						Aside::Step(from, step, bytes) => {
							let mut random = chance;
							let mut ctx = Ctx {
								handshakes: handshakes.as_ref(),
								listed: &listed,
								chance: &mut random,
							};
							moved.extend(routed.step(&mut ctx, from, step, bytes, now));
						}
						Aside::Sealed(from, id, bytes) => {
							if let Some(online) = online.as_mut() {
								let (out, more) = online.sealed(from, &id, &bytes, now);
								outs.extend(out);
								events.extend(more);
							}
						}
						Aside::Came(came) => {
							let (out, act, more) = came_whole((relay, online), came, &values, now);
							outs.extend(out);
							acts.extend(act);
							events.extend(more);
						}
					}
				}
				let through = Through {
					sync,
					relay,
					online,
					routed,
					handshakes,
					aside,
					relays: &relays,
					values: &values,
				};
				let (send, more) = said(through, reachable, (outs, acts), moved, now);
				events.extend(more);
				(send, events)
			};
			for (to, message) in &send {
				self.send(*to, message);
			}
			self.wallet_events(shared, reachable, events);
		}
	}

	fn wallet_events(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		events: Vec<Event>,
	) {
		let now = time::now();
		// (What was put by until its signatures are checked: now that the
		// chain is let go of.)
		self.aside(shared, reachable, now);
		for event in events {
			let event = match event {
				Event::Publish(way, bytes) => {
					self.publish(shared, reachable, (way, bytes), now);
					continue;
				}
				Event::Published(id, took) => {
					self.published(shared, &id, took);
					continue;
				}
				Event::Misled(from) => {
					self.strike(&from, now);
					continue;
				}
				event => event,
			};
			let Some(wallet) = self.wallet.clone() else {
				return;
			};
			match event {
				Event::Asked(asked) => {
					// A slate that the wallet has answered, of no invoice, is
					// not answered again, of whoever sends it again: nor
					// taken, so that whoever sent it is told so at once.
					if purse(&wallet).answered_slate(&asked.slate.id) {
						self.log_debug(|| String::from("A slate that was answered came again"));
						self.decided(shared, reachable, &asked, false, now);
						continue;
					}
					// One of an invoice that the wallet made is answered as
					// that invoice, or answered again as it was, or refused:
					// none can be of one but who was given it. One of none
					// is answered as any payment asked of the wallet, unless
					// only invoices are. And no more are in a minute than so
					// many, but those of an open invoice ([`answers`]). Each
					// is two signatures, a key and a writing of the wallet's
					// file, for whoever knows the wallet's address and cares
					// to send one.
					let invoiced = purse(&wallet).invoicing(&asked.slate, now / 1000);
					// (And of those that are not, so many are told of a
					// minute: [`Untold`].)
					let (answers, untold) = {
						let mut guard = chained(shared);
						let Chained {
							asked: of_late,
							asked_again,
							asked_most,
							auto_receive,
							untold,
							..
						} = &mut *guard;
						// (One answered again, by its invoice: and those of
						// no invoice asked of in the last minute let go.)
						asked_again.retain(|_, times| {
							times
								.back()
								.is_some_and(|at| now.saturating_sub(*at) < 60_000)
						});
						let of_late = match invoiced {
							Some(wallet::Invoicing::Again) => {
								asked_again.entry(asked.slate.id).or_default()
							}
							_ => of_late,
						};
						let answers = answers(of_late, (*asked_most, *auto_receive), invoiced, now);
						let untold = answers.is_err().then(|| untold.tell(now)).flatten();
						(answers, untold)
					};
					let why = match answers {
						Ok(()) => None,
						Err(Turned::Uninvoiced) => Some(String::from(
							"it is of no invoice of this wallet's, and only invoices are",
						)),
						Err(Turned::Many(most)) => {
							Some(format!("more than {} came in a minute", most))
						}
						Err(Turned::Refused) => Some(String::from(
							"it is of an invoice of this wallet's that does not take it",
						)),
					};
					// Not answered: and not taken, so that whoever sent it is
					// told so at once, and may send it again.
					if why.is_some() {
						self.decided(shared, reachable, &asked, false, now);
					}
					if let Some(why) = why {
						let Some(untold) = untold else {
							continue;
						};
						let others = match untold {
							0 => String::new(),
							count => format!(" (and {} more since, not told of)", count),
						};
						let told = format!(
							"Payment {} of {} came, and was not answered: {}{}",
							payment(&asked.slate),
							console::coins(asked.slate.amount),
							why,
							others
						);
						self.main_log.log(&told);
						continue;
					}
					// (What it signs, it signs with neither the wallet nor
					// the chain held.)
					let answered = answer_slate(&wallet, shared, &asked.slate, now / 1000);
					let (payment, paid) =
						(payment(&asked.slate), console::coins(asked.slate.amount));
					let answer = match answered {
						Ok(answer) => answer,
						Err(why) => {
							let told = format!(
								"Payment {} of {} came, and was not answered: {}",
								payment,
								paid,
								console::unable(why)
							);
							self.tell(&told);
							self.decided(shared, reachable, &asked, false, now);
							continue;
						}
					};
					// Taken: it is answered.
					self.decided(shared, reachable, &asked, true, now);
					// Sealed and signed, before the chain is taken.
					let sealed = chance().and_then(|chance| {
						let identity = signing_key(&wallet);
						Online::sealed_answer(&identity, &asked, &answer, &chance)
					});
					let send = {
						let mut guard = chained(shared);
						let relays = guard.onion_relays();
						let Chained {
							chain,
							online,
							sync,
							relay,
							routed,
							handshakes,
							aside,
							..
						} = &mut *guard;
						let out = (online.as_mut().zip(sealed))
							.map(|(online, sealed)| online.answered(&asked, sealed, now));
						let values =
							|name: &Name| chain.names().record(name).map(|record| record.value);
						let through = Through {
							sync,
							relay,
							online,
							routed,
							handshakes,
							aside,
							relays: &relays,
							values: &values,
						};
						said(
							through,
							reachable,
							(out.into_iter().collect(), Vec::new()),
							Vec::new(),
							now,
						)
					};
					let (send, more) = send;
					for (to, message) in &send {
						self.send(*to, message);
					}
					self.wallet_events(shared, reachable, more);
					let of = match invoiced {
						Some(_) => format!(", for invoice {}", display::hex(&asked.slate.id)),
						None => String::new(),
					};
					let again = match invoiced {
						Some(wallet::Invoicing::Again) => ", answered again as before",
						_ => "",
					};
					let told = format!(
						"Payment {} received: {} to this wallet{}{}, unverified until a block has it",
						payment, paid, of, again
					);
					self.tell(&told);
				}
				Event::Answered(answer, to) => {
					let (payment, paid) = (payment(&answer), console::coins(answer.amount));
					// (Of a name under a name: whom it was found to be.)
					purse(&wallet).answered_by(&answer.id, to);
					let finished = finish_slate(&wallet, &answer, Some(to));
					let transaction = match finished {
						Ok(transaction) => transaction,
						Err(why) => {
							let told = format!(
								"Payment {} answered by wallet {}, and not signed: {}",
								payment,
								crate::address::short(&to),
								console::unable(why)
							);
							self.tell(&told);
							continue;
						}
					};
					let id = transaction.id();
					let told = match self.submit(transaction) {
						Ok(_) => format!(
							"Payment {} answered by wallet {}: signed and sent, transaction {}, {} with a fee of {}",
							payment,
							crate::address::short(&to),
							console::short(&id),
							paid,
							console::coins(answer.fee)
						),
						Err(unwanted) => {
							// It is the wallet's again, and the slate is to be
							// finished yet: as at the prompt.
							let mut wallet = purse(&wallet);
							wallet.release(&id);
							wallet.reopen(&answer);
							let _ = wallet.save();
							format!(
								"Payment {} answered by wallet {}, and the pool did not take it: {:?}",
								payment,
								crate::address::short(&to),
								unwanted
							)
						}
					};
					self.tell(&told);
				}
				Event::Passed(slate, to) => {
					let told = format!(
						"Payment {} passed on to wallet {}: its answer is waited for",
						payment(&slate),
						crate::address::short(&to)
					);
					self.tell(&told);
				}
				Event::Failed(slate, to, why) => {
					purse(&wallet).abandon(&slate.id);
					let told = format!(
						"Payment {} to wallet {} given up, and nothing spent: {}",
						payment(&slate),
						crate::address::short(&to),
						why
					);
					self.tell(&told);
				}
				Event::Twin(at) => {
					let told = format!(
						"Warning: this wallet is announced at {} by another node as well: is it running twice?",
						at
					);
					self.tell(&told);
				}
				Event::Named(cert) => {
					// Held, or not: and whoever gave it is told so.
					let held = self.named(shared, &cert, now);
					let out = |online: &mut Online| online.decided_named(&cert, held);
					self.said_of_wallet(shared, reachable, out, now);
				}
				Event::Given(to) => {
					let mut wallet = purse(&wallet);
					let given: Vec<(Digest, Given)> = (wallet.given_names().iter())
						.filter(|(_, given)| given.holder == to && !given.given)
						.map(|(point, given)| (*point, *given))
						.collect();
					for (point, given) in given {
						let _ = wallet.give_name(
							point,
							Given {
								given: true,
								..given
							},
						);
						let told = format!(
							"Name {}@{} given to wallet {}",
							given.label,
							given.name,
							crate::address::short(&to)
						);
						self.main_log.log(&told);
					}
				}
				Event::NotGiven(to, why) => {
					let told = format!(
						"A name under a name was not given to wallet {}, and is given again later: {}",
						crate::address::short(&to),
						why
					);
					self.main_log.log(&told);
				}
				Event::Publish(..) | Event::Published(..) | Event::Misled(..) => {}
			}
		}
	}

	/// The wallet takes the slate that came as `asked`, or not (`taken`):
	/// the node that it came by is told so, as all else is that the
	/// wallet says ([`said`]), along a way or not. One that is not taken
	/// is not kept as taken, and whoever sent it is told at once.
	fn decided(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		asked: &Asked,
		taken: bool,
		now: u64,
	) {
		let out = |online: &mut Online| online.decided(asked, taken);
		self.said_of_wallet(shared, reachable, out, now);
	}

	/// What the wallet online says, as `out` gives it: said as all else
	/// is that it says ([`said`]), along a way or not.
	fn said_of_wallet(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		out: impl FnOnce(&mut Online) -> Option<Out>,
		now: u64,
	) {
		let (send, more) = {
			let mut guard = chained(shared);
			let relays = guard.onion_relays();
			let Chained {
				chain,
				online,
				sync,
				relay,
				routed,
				handshakes,
				aside,
				..
			} = &mut *guard;
			let Some(out) = online.as_mut().and_then(out) else {
				return;
			};
			let values = |name: &Name| chain.names().record(name).map(|record| record.value);
			let through = Through {
				sync,
				relay,
				online,
				routed,
				handshakes,
				aside,
				relays: &relays,
				values: &values,
			};
			said(through, reachable, (vec![out], Vec::new()), Vec::new(), now)
		};
		for (to, message) in &send {
			self.send(*to, message);
		}
		self.wallet_events(shared, reachable, more);
	}

	/// A certificate of a name under a name, `cert`, came to this
	/// wallet: held, and the wallet reached by the name, if it names this
	/// wallet, holds, and is signed by the key that the name stands for on
	/// the chain; and if it is later than one held of it, or there is room
	/// for another.
	fn named(&mut self, shared: &Shared, cert: &[u8], now: u64) -> bool {
		let Some(wallet) = self.wallet.clone() else {
			return false;
		};
		let Some(read) = subname::read(cert, now / 1000) else {
			return false;
		};
		// (The chain and the wallet are taken one after the other, and
		// never both: the wallet writes what it holds to its file, which
		// is not done with the chain held.)
		let (value, own, most) = {
			let guard = chained(shared);
			let record = guard.chain.names().record(&read.name);
			let own = guard.online.as_ref().map(Online::id);
			(record.map(|record| record.value), own, guard.max_names)
		};
		if value != Some(read.by) || own != Some(read.holder) {
			return false;
		}
		let held = wallet::Held {
			seq: read.seq,
			expires: read.expires,
			cert: cert.to_vec(),
		};
		let point = read.point();
		let (new, holds) = {
			let mut wallet = purse(&wallet);
			let new = !wallet.held_names().contains_key(&point);
			(new, wallet.hold_name(point, held, most))
		};
		if !holds {
			if new {
				let told = format!(
					"Name {}@{} came, and is not held: the wallet is reached by as many names as it may be (--max-names)",
					read.label, read.name
				);
				self.main_log.log(&told);
			}
			return false;
		}
		if let Some(online) = chained(shared).online.as_mut() {
			online.hold(point, cert.to_vec());
		}
		if new {
			let told = format!(
				"Name {}@{} is this wallet's, given by wallet {}: it is reached by it",
				read.label,
				read.name,
				crate::address::short(&read.by)
			);
			self.tell(&told);
		}
		true
	}

	/// Writes the pool to its file ([`POOL_FILE`]), every so often
	/// ([`POOL_EVERY`]), if it is other than it was when it was last
	/// written: to a file beside it, which then takes its place, so that
	/// a node that stops as it is written has the one before. (Not as the
	/// node stops: a node that stops has no say in when.)
	fn keep_pool(&mut self, shared: &Shared, now: u64) {
		let (path, bytes) = {
			let mut guard = chained(shared);
			let Some(path) = guard.pool_file.clone() else {
				return;
			};
			let (at, was) = guard.pool_kept;
			let mark = guard.pool.mark();
			if now.saturating_sub(at) < POOL_EVERY || mark == was {
				return;
			}
			guard.pool_kept = (now, mark);
			(path, guard.pool.kept())
		};
		let beside = path.with_extension("new");
		let written = fs::write(&beside, &bytes).and_then(|()| fs::rename(&beside, &path));
		if let Err(err) = written {
			// (Written again at the next look.)
			chained(shared).pool_kept.1 = (0, 0, 0);
			let told = format!("Cannot keep the pool in '{}': {}", path.display(), err);
			self.main_log.log(&told);
		}
	}

	/// Of the names under names that the wallet gave and holds, at `now`:
	/// those it holds whose certificates ran out are let go; and each that
	/// it gave is signed again when it is due ([`subname::RENEWED`]), and
	/// given again if it was not passed on a while ago, while the name
	/// stands for this wallet still.
	fn subnames(&mut self, shared: &Shared, reachable: &[(SocketAddr, Cookie)], now: u64) {
		/// How long a certificate that was not passed on waits to be given
		/// again, in milliseconds.
		const AGAIN: u64 = 600_000;
		let Some(wallet) = self.wallet.clone() else {
			return;
		};
		let seconds = now / 1000;
		// (The wallet and the chain are taken one after the other, and
		// never both; and what is signed is signed with neither.)
		let (ran_out, given): (Vec<Digest>, Vec<(Digest, Given)>) = {
			let wallet = purse(&wallet);
			let ran_out = (wallet.held_names().iter())
				.filter(|(_, held)| held.expires <= seconds)
				.map(|(point, _)| *point)
				.collect();
			let given = wallet.given_names().iter();
			(
				ran_out,
				given.map(|(point, given)| (*point, *given)).collect(),
			)
		};
		if !ran_out.is_empty() {
			let mut wallet = purse(&wallet);
			for point in &ran_out {
				wallet.let_go_name(point);
			}
			drop(wallet);
			if let Some(online) = chained(shared).online.as_mut() {
				ran_out.iter().for_each(|point| online.let_go(point));
			}
		}
		if given.is_empty() {
			return;
		}
		let due = |given: &Given, tried: Option<&u64>| {
			let renew = given.expires.saturating_sub(seconds) <= subname::HOLDS - subname::RENEWED;
			let again = !given.given && tried.is_none_or(|at| now.saturating_sub(*at) >= AGAIN);
			renew || again
		};
		let due: Vec<(Digest, Given)> = {
			let guard = chained(shared);
			// (Its id as the node has it: it is long to make of the seed,
			// and this is done each second.)
			let own = guard.online.as_ref().map(|online| online.id());
			let stands = |name: &Name| guard.chain.names().record(name).map(|record| record.value);
			let due = |(point, given): &(Digest, Given)| {
				let own = own.is_some() && stands(&given.name) == own;
				own && due(given, guard.naming.get(point))
			};
			given.into_iter().filter(due).collect()
		};
		if due.is_empty() {
			return;
		}
		let identity = signing_key(&wallet);
		let mut told = Vec::new();
		for (point, given) in due {
			let renew = given.expires.saturating_sub(seconds) <= subname::HOLDS - subname::RENEWED;
			let (seq, expires) = match renew {
				true => (seconds.max(given.seq + 1), seconds + subname::HOLDS),
				false => (given.seq, given.expires),
			};
			let names = (&given.label, &given.name);
			let cert = subname::certify(&identity, names, &given.holder, (seq, expires));
			let again = Given {
				seq,
				expires,
				given: given.given && !renew,
				..given
			};
			if purse(&wallet).give_name(point, again).is_err() {
				continue;
			}
			chained(shared).naming.insert(point, now);
			let given = (point, again);
			told.extend(give_cert(&wallet, shared, reachable, given, cert, now));
		}
		for line in told {
			self.main_log.log(&line);
		}
	}

	/// A relay said what became of the transaction `id` of the wallet's
	/// that it was given to tell of: taken, it is told of, and is given
	/// to none other; not, another is given it at the next look
	/// ([`Server::republish`]).
	fn published(&mut self, shared: &Shared, id: &Digest, took: bool) {
		let mut guard = chained(shared);
		let via = match took {
			true => guard.publishing.remove(id).map(|publishing| publishing.via),
			false => guard.publishing.get_mut(id).map(|publishing| {
				publishing.at = 0;
				publishing.via
			}),
		};
		drop(guard);
		let Some(via) = via else {
			return;
		};
		let short = display::hex(&id[..8]);
		match took {
			true => {
				self.log_debug(|| format!("Transaction {} told of by the relay {}", short, via))
			}
			false => self.main_log.log(&format!(
				"Transaction {} not taken by the relay {}: another is given it",
				short, via
			)),
		}
	}

	/// Of the transactions of the wallet's given to relays to tell of
	/// ([`Publishing`]), at `now`: one that a relay has not said it took
	/// in a while is given to another, as many as [`PUBLISH_TRIES`]; then
	/// it is given up, and told of by nobody. One that the pool has had of
	/// a peer since is forgotten: it was told of. What is said along ways, and what is told of, are
	/// given.
	fn republish(guard: &mut Chained, now: u64) -> (Vec<Moved>, Vec<String>) {
		let (mut moved, mut told) = (Vec::new(), Vec::new());
		let late: Vec<Digest> = guard
			.publishing
			.iter()
			.filter(|(_, publishing)| now.saturating_sub(publishing.at) >= PUBLISH_WAIT)
			.map(|(id, _)| *id)
			.collect();
		for id in late {
			let short = display::hex(&id[..8]);
			let Some(publishing) = guard.publishing.get(&id).cloned() else {
				continue;
			};
			// Had of a peer: told of, as by the relay.
			if guard.pool.get(&id).is_some() {
				guard.publishing.remove(&id);
				continue;
			}
			let relay = guard.publisher(Some(publishing.via));
			let Some(relay) = relay.filter(|_| publishing.tries < PUBLISH_TRIES) else {
				guard.publishing.remove(&id);
				told.push(format!(
					"Transaction {} was taken by no relay, of {} given it: it is told of by nobody ('resend' gives it again)",
					short, publishing.tries
				));
				continue;
			};
			let said = [&[way::PUBLISH][..], &publishing.bytes].concat();
			moved.extend(guard.routed.say(Purpose::Send, relay, said, now));
			let again = Publishing {
				via: relay.1,
				at: now,
				tries: publishing.tries + 1,
				..publishing
			};
			guard.publishing.insert(id, again);
		}
		(moved, told)
	}

	/// The peer at `from` sent what no honest peer sends, at `now`: a
	/// strike, which bans its host at so many ([`Peers::strike`]). Told
	/// of in the main log, if it is banned.
	fn strike(&mut self, from: &SocketAddr, now: u64) {
		self.log_debug(|| format!("Strike against {}", from));
		if let Some(host) = self.peers.strike(from, now) {
			let told = format!(
				"Banned {}: it sent what no honest peer sends, too often",
				host
			);
			self.main_log.log(&told);
		}
	}

	fn follow(
		&mut self,
		mut request: Option<&mut Request>,
		outcome: sync::Outcome,
		reachable: &[(SocketAddr, Cookie)],
		now: u64,
	) {
		for peer in &outcome.strikes {
			self.strike(peer, now);
		}
		for (to, message) in &outcome.send {
			let sent = self.send(*to, message);
			if let (Some(bytes), Some(request)) = (sent, request.as_deref_mut()) {
				request.replied(message.name(), bytes);
			}
		}
		if outcome.moved {
			self.moved(reachable, now);
		}
		// What the node has begun to take, or is done taking, of the
		// headers, the state and the blocks: told after the blocks that
		// the chain came to by this are, so that it is not said to be
		// done before the last of them is told of.
		let Some(shared) = self.chain.clone() else {
			return;
		};
		let phases = {
			let mut guard = chained(&shared);
			let Chained { chain, sync, .. } = &mut *guard;
			sync.phases(chain, now)
		};
		for phase in phases {
			self.main_log.log(&phase_line(&phase));
		}
	}

	/// Tells `reachable` of the last block of the chain, which is
	/// another than it was, and tells of it in the main log.
	fn moved(&mut self, reachable: &[(SocketAddr, Cookie)], now: u64) {
		let Some(shared) = self.chain.clone() else {
			return;
		};
		// The chain is held for as long as it takes to copy out what
		// is wanted of it: the block is read, and the pool gone
		// through, with it let go.
		let (send, tip, last, (pooled, shelved), before, earlier) = {
			let mut guard = chained(&shared);
			let Chained {
				chain,
				sync,
				pool,
				told,
				..
			} = &mut *guard;
			let send = sync.announce(chain, reachable, now);
			let before = chain.named_before(&chain.best()).cloned();
			let last = chain.held(&chain.best());
			// The blocks between the last that was told of and this
			// one, where the chain came on by more than one at once, as
			// when two came together: each is told of, and what it did
			// to the names, which is told of nowhere else. (Not of very
			// many, as when a node catches up: nor where the chain is
			// another than the one that was told of.)
			let (height, best) = (chain.height(), chain.best());
			let on = chain.at(told.0) == Some(told.1) && told.0 < height;
			let from = match on {
				true => (told.0 + 1).max(height.saturating_sub(TOLD_MOST)),
				false => height,
			};
			let earlier: Vec<Earlier> = (from..height)
				.filter_map(|height| {
					let id = chain.at(height)?;
					let before = chain.named_before(&id).cloned().unwrap_or_default();
					let next = chain.next_before(height + 1)?;
					Some((height, id, chain.held(&id)?, before, next))
				})
				.collect();
			*told = (height, best);
			(
				send,
				chain.tip(),
				last,
				(pool.all(), pool.shelved()),
				before.unwrap_or_default(),
				earlier,
			)
		};
		for (height, id, held, before, next) in earlier {
			let bytes = match held {
				Held::Bytes(bytes) => Some(bytes),
				Held::Kept(blocks) => blocks.block(&id),
			};
			let body = bytes.and_then(|bytes| body::unpack(&bytes));
			let body = body.map(|(body, _)| body).unwrap_or_default();
			let told = format!(
				"Chain is at height {}: block {}",
				display::commas(u64::from(height)),
				display::hex(&id[..8])
			);
			self.main_log.log(&told);
			for told in names_lines(&body, next, &before) {
				self.main_log.log(&told);
			}
		}
		for (to, message) in &send {
			self.send(*to, message);
		}
		let (height, id) = (tip.height(), tip.best());
		// The pool is gone through again: what the chain's blocks
		// spend is spent. If the chain is at another block when that
		// is done, it is done again for that one, by whoever saw it
		// get there.
		let last = last.and_then(|held| match held {
			Held::Bytes(bytes) => Some(bytes),
			Held::Kept(blocks) => blocks.block(&id),
		});
		let body = last.and_then(|bytes| body::unpack(&bytes));
		let body = body.map(|(body, _)| body).unwrap_or_default();
		// What it says of what blocks have room for.
		chained(&shared).pool.block_came(body.spent.len());
		// (And what is on the shelf looked at, which a block taken back
		// may have given back.)
		if !pooled.is_empty() || shelved > 0 {
			let settled = Settled::of(pooled, (tip.outputs(), tip.names()), height + 1);
			let mut guard = chained(&shared);
			let Chained {
				chain, pool, sync, ..
			} = &mut *guard;
			if chain.best() == id {
				// Of what was let go, what the block made is in it: what
				// each paid, and how long it waited, is remembered.
				let gone = pool.settled(settled, (chain.outputs(), chain.names()), height + 1);
				pool.confirmed(&gone, &body.made, now / 1000);
				// What came back from the shelf is told of again.
				let returned = pool.take_returned();
				let send = sync.have(&returned, reachable, None);
				drop(guard);
				for (to, message) in &send {
					self.send(*to, message);
				}
				for id in returned {
					let told = format!(
						"Transaction {} is in the pool again: the block that had what it spends was taken back",
						display::hex(&id[..8])
					);
					self.main_log.log(&told);
				}
			}
		}
		let named = names_lines(&body, tip.outputs().next(), &before);
		let height = display::commas(u64::from(height));
		let told = format!(
			"Chain is at height {}: block {}",
			height,
			display::hex(&id[..8])
		);
		self.main_log.log(&told);
		for told in named {
			self.main_log.log(&told);
		}
		self.wallet_follows();
	}

	/// The wallet comes to where the chain is: and is kept, if
	/// anything of it is other than it was. It is taken before the
	/// chain is, as wherever both are.
	fn wallet_follows(&mut self) {
		let (Some(wallet), Some(shared)) = (self.wallet.clone(), self.chain.clone()) else {
			return;
		};
		let mut wallet = purse(&wallet);
		// The chain is held for as long as it takes to copy out what
		// the wallet is to go through: and the wallet goes through
		// it, reading the blocks, with the chain let go.
		let (height, trail) = wallet.trail();
		let seen = chained(&shared).chain.seen(height, &trail);
		let mut changed = wallet.follow(&seen);
		// Invoices whose time is past, that no slate answered, are given
		// up. (And kept, as they are given up.)
		let expired = wallet.expire_invoices(time::now() / 1000);
		// A payment's proof that is not made of the chain as it is, its
		// output being spent already: of the outputs and names as they
		// were after the block that made it, if that is not too long ago
		// to be had. Copied out with the chain held, and made with it let
		// go.
		for made in wallet.unproven() {
			let unwound = {
				let guard = chained(&shared);
				guard.chain.at(made).and_then(|id| guard.chain.unwound(&id))
			};
			if let Some((outputs, names)) = unwound.map(chain::Unwound::view) {
				changed |= wallet.prove(made, &outputs, &names);
			}
		}
		let kept = match changed {
			true => wallet.save(),
			false => Ok(()),
		};
		let settled = wallet.take_settled();
		let again = wallet.take_again();
		drop(wallet);
		// What blocks taken back had of the wallet's is given to the
		// pool again, and told of: nobody else has it whole.
		for transaction in again {
			let id = console::short(&transaction.id());
			let told = match self.submit(transaction) {
				Ok(_) => format!("Transaction {}, of a block taken back, is given again", id),
				Err(why) => format!(
					"Transaction {}, of a block taken back, is not taken again: {}",
					id, why
				),
			};
			self.tell(&told);
		}
		if let Err(err) = kept {
			self.main_log
				.log(&format!("Cannot write the wallet: {}", err));
		}
		for row in expired {
			let told = format!(
				"The invoice of row {} is given up: no one paid it in time",
				row
			);
			self.main_log.log(&told);
		}
		// What the blocks settled of the wallet's is told of in the main
		// log alone, and never at the prompt: whoever is there was told
		// when what was sent was sent, and when what was paid came, and
		// is not broken in on, while typing, by what no one asked for.
		// (What was paid otherwise than it was to be is in the log too,
		// and is said by the prompt's `outputs` and `payments` when they
		// are asked.)
		for settled in settled {
			let told = match settled {
				wallet::Settled::Received(amount, height) => format!(
					"Received {} to this wallet: in block {}",
					console::coins(amount),
					display::commas(u64::from(height))
				),
				wallet::Settled::Invoiced(number, amount, height) => format!(
					"Received {} to this wallet, for invoice {}: in block {}",
					console::coins(amount),
					display::hex(&number),
					display::commas(u64::from(height))
				),
				wallet::Settled::Sent(id, paid, height) => format!(
					"Sent {}: transaction {} is in block {}",
					console::coins(paid),
					console::short(&id),
					display::commas(u64::from(height))
				),
				wallet::Settled::SentBy(id, paid, height) => format!(
					"Sent {}: transaction {} is in a block, no later than block {}",
					console::coins(paid),
					console::short(&id),
					display::commas(u64::from(height))
				),
				wallet::Settled::GivenUp(id, paid, height) => format!(
					"Transaction {}, which was to pay {}, is given up: it spent what block {} made, \
					 and that block was taken back. What else it spent is this wallet's to spend \
					 again, and the payment is to be made again if it is still wanted",
					console::short(&id),
					console::coins(paid),
					display::commas(u64::from(height))
				),
				wallet::Settled::Found(position, amount, height) => format!(
					"Scan: an output of this wallet's that it did not have, of {}, at position {}, \
					 made in block {}",
					console::coins(amount),
					display::commas(position),
					display::commas(u64::from(height))
				),
				wallet::Settled::Gone(position, amount) => format!(
					"Scan: the output at position {}, of {}, which this wallet had as its own to \
					 spend, is not in the chain: it is the wallet's no more",
					display::commas(position),
					console::coins(amount)
				),
				wallet::Settled::Scanned(found, gone) => format!(
					"Scan: {} found that this wallet did not have, and {} let go that the chain \
					 has not",
					display::commas(found as u64),
					display::commas(gone as u64)
				),
				wallet::Settled::Otherwise(amount, height) => format!(
					"Received {} to this wallet: in block {}, but not as it was answered (under \
					 another memo), so whoever paid has no proof of it",
					console::coins(amount),
					display::commas(u64::from(height))
				),
				wallet::Settled::Unrecoverable(position, amount, height) => format!(
					"Received {} to this wallet in block {}, at position {}, under a memo that is \
					 not its own: a wallet made again from its seed would not find it. 'sweep {}' \
					 pays it back to this wallet under its own",
					console::coins(amount),
					display::commas(u64::from(height)),
					display::commas(position),
					position
				),
			};
			self.main_log.log(&told);
		}
	}

	/// Takes `transaction` into the pool, if it would hold in the
	/// next block: one that is taken is told of to the peers. What
	/// came of it is told of in the main log.
	///
	/// In onion mode it is told of by none of this node's peers: it is
	/// given along a way to a relay, which tells of it as its own
	/// ([`Publishing`]), so that whoever it pays does not learn from where
	/// it was first told of whose it is. One that the pool has already
	/// is given to a relay again (`resend`).
	fn submit(&mut self, transaction: Transaction) -> Result<Digest, Unwanted> {
		let Some(shared) = self.chain.clone() else {
			return Err(Unwanted::Full);
		};
		let bytes = body::encode(std::slice::from_ref(&transaction));
		let bytes_len = bytes.len();
		let id = display::hex(&transaction.id()[..8]);
		let (spends, makes, leaves) = (
			transaction.inputs.len() + transaction.policies.len(),
			transaction.outputs.len(),
			transaction.fee(),
		);
		let named = transaction.operations.len();
		// How many of what it spends are under policies: said with
		// them, if any are.
		let spends = match transaction.policies.len() {
			0 => spends.to_string(),
			under => format!("{} ({} under policies)", spends, under),
		};
		let reachable = self.peers.reachable();
		// It is held to the rules of the next block with the chain
		// let go, by the chain's last block as it is copied out: and
		// the pool takes it so, if the chain is there still.
		let tip = chained(&shared).chain.tip();
		let state = (tip.outputs(), tip.names());
		let held = pool::holds(&transaction, state, tip.height() + 1);
		let now = time::now();
		let seconds = now / 1000;
		let whole = transaction.id();
		let (taken, send, moved, by, too_long) = {
			let mut guard = chained(&shared);
			let fits = bytes.len() <= PUBLISH_MOST;
			let publisher = guard.by_ways().then(|| guard.publisher(None)).flatten();
			let Chained {
				chain,
				sync,
				pool,
				routed,
				publishing,
				..
			} = &mut *guard;
			let taken = match (chain.best() == tip.best(), held) {
				(true, Ok(())) => pool.take_checked(transaction, seconds),
				(true, Err(refused)) => Err(Unwanted::Refused(refused)),
				(false, _) => {
					let state = (chain.outputs(), chain.names());
					pool.take(transaction, state, chain.height() + 1, seconds)
				}
			};
			// By a relay, in onion mode: one that the pool has already as
			// well, given again.
			let publish = match (&taken, publisher) {
				(Ok(_) | Err(Unwanted::Known), Some(relay)) if fits => Some(relay),
				_ => None,
			};
			let (send, moved) = match (&taken, publish) {
				(Ok(_) | Err(Unwanted::Known), Some(relay)) => {
					let said = [&[way::PUBLISH][..], &bytes].concat();
					let moved = routed.say(Purpose::Send, relay, said, now);
					let publishing_it = Publishing {
						bytes,
						via: relay.1,
						at: now,
						tries: 1,
					};
					publishing.insert(whole, publishing_it);
					// Told of by this node to nobody from now, and not from
					// the next tick: a peer that comes meanwhile is told what
					// the pool has ([`Sync::greet`]).
					sync.withheld.insert(whole);
					// And not in the pool: which is as every other node's
					// that has not had it of a peer yet. So it is given to
					// nobody that asks for it by its id, nor told of when
					// what the pool let go comes back, nor in a block of
					// this node's; it is asked for of a peer that tells of
					// it, as any node asks; and what the pool takes, as a
					// copy of a reveal in it, is what any node's takes. It
					// comes to the pool as it comes to any, once a peer
					// tells of it: whatever the relay said, and if no relay
					// took it at all.
					pool.remove(&whole);
					(Vec::new(), moved)
				}
				(Ok(id), None) => (sync.have(&[*id], &reachable, None), Vec::new()),
				_ => (Vec::new(), Vec::new()),
			};
			let taken = match (taken, publish) {
				(Err(Unwanted::Known), Some(_)) => Ok(whole),
				(taken, _) => taken,
			};
			let too_long = publisher.is_some() && !fits;
			(taken, send, moved, publish, too_long)
		};
		for (to, message) in &send {
			self.send(*to, message);
		}
		self.along(&shared, &reachable, (Vec::new(), moved), now);
		let told = match &taken {
			Ok(_) if named > 0 => format!(
				"Transaction {} taken: spends {}, makes {}, {} on names, leaves {}",
				id,
				spends,
				makes,
				named,
				display::commas(leaves)
			),
			Ok(_) => format!(
				"Transaction {} taken: spends {}, makes {}, leaves {}",
				id,
				spends,
				makes,
				display::commas(leaves)
			),
			Err(unwanted) => format!("Transaction {} not taken: {}", id, unwanted),
		};
		// How it goes out: by a relay, or, too long for a way, told of by
		// this node.
		let how = match (&taken, by) {
			(Ok(_), Some(relay)) => format!(", given to the relay {} to tell of", relay.1),
			(Ok(_), None) if too_long => format!(
				", told of by this node: {} bytes, longer than a way carries ({})",
				display::commas(bytes_len as u64),
				display::commas(PUBLISH_MOST as u64)
			),
			_ => String::new(),
		};
		self.main_log.log(&(told + &how));
		taken
	}

	/// What is said along ways, `moved`, and what a relay is to do of
	/// what came to it, `acts`: done, sent, and what comes of it for the
	/// wallet and the node done as well ([`said`]).
	fn along(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		(acts, moved): (Vec<Act>, Vec<Moved>),
		now: u64,
	) {
		if acts.is_empty() && moved.is_empty() {
			return;
		}
		let (send, events) = {
			let mut guard = chained(shared);
			let relays = guard.onion_relays();
			let Chained {
				chain,
				online,
				sync,
				relay,
				routed,
				handshakes,
				aside,
				..
			} = &mut *guard;
			let values = |name: &Name| chain.names().record(name).map(|record| record.value);
			let through = Through {
				sync,
				relay,
				online,
				routed,
				handshakes,
				aside,
				relays: &relays,
				values: &values,
			};
			said(through, reachable, (Vec::new(), acts), moved, now)
		};
		for (to, message) in &send {
			self.send(*to, message);
		}
		self.wallet_events(shared, reachable, events);
	}

	/// A transaction that came at the end of the way `way` through this
	/// node, as `bytes`, to be told of as the node's own
	/// ([`way::PUBLISH`]): pooled, if the pool takes it, and told of to
	/// the peers; and what became of it said back down the way.
	fn publish(
		&mut self,
		shared: &Shared,
		reachable: &[(SocketAddr, Cookie)],
		(way, bytes): ((SocketAddr, u64), Vec<u8>),
		now: u64,
	) {
		let Some(transaction) = body::decode(&bytes).and_then(|mut all| match all.len() {
			1 => all.pop(),
			_ => None,
		}) else {
			return;
		};
		let id = transaction.id();
		// Held to the rules of the next block with the chain let go, as
		// one that came from a peer is: if the pool would take it.
		let seconds = now / 1000;
		let (tip, asked) = {
			let mut guard = chained(shared);
			(
				guard.chain.tip(),
				guard.pool.would_take(&transaction, seconds),
			)
		};
		let state = (tip.outputs(), tip.names());
		let held = match asked {
			Ok(()) => pool::holds(&transaction, state, tip.height() + 1),
			Err(_) => Ok(()),
		};
		let (taken, send) = {
			let mut guard = chained(shared);
			let Chained {
				chain, sync, pool, ..
			} = &mut *guard;
			let taken = match (chain.best() == tip.best(), held) {
				_ if asked.is_err() => asked.map(|()| id),
				(true, Ok(())) => pool.take_checked(transaction, seconds),
				(true, Err(refused)) => Err(Unwanted::Refused(refused)),
				(false, _) => {
					let state = (chain.outputs(), chain.names());
					pool.take(transaction, state, chain.height() + 1, seconds)
				}
			};
			let send = match &taken {
				Ok(id) => sync.have(&[*id], reachable, None),
				Err(_) => Vec::new(),
			};
			(taken, send)
		};
		for (to, message) in &send {
			self.send(*to, message);
		}
		let short = display::hex(&id[..8]);
		match &taken {
			Ok(_) => self
				.main_log
				.log(&format!("Transaction {} taken along a way", short)),
			Err(unwanted) => self
				.log_debug(|| format!("Transaction {} not taken along a way: {}", short, unwanted)),
		}
		// Taken, or had already: the relay has it, and tells of it.
		let took = matches!(taken, Ok(_) | Err(Unwanted::Known));
		let said = [&[way::PUBLISHED][..], &id, &[u8::from(!took)]].concat();
		self.along(
			shared,
			reachable,
			(vec![Act::Say(way, said)], Vec::new()),
			now,
		);
	}

	/// The miner's table of the work, as the file `kept` has it: as
	/// many of its items as work that reads among `2^log_items` wants,
	/// if they are there. Some of them are made again, and held
	/// against it: a file whose items are not right, or that is no
	/// table, or cannot be read, is told of, and the table is one of
	/// no items, to be made. Whether the file is then to be written
	/// from its beginning is given with it.
	fn table_read(&mut self, kept: &Path, work: &Params, log_items: u32) -> (Table, bool) {
		let began = Instant::now();
		let named = kept.display();
		let table = match table::read(kept, work, log_items) {
			Ok(table) => table,
			Err(err) => {
				let told = format!("Cannot read the work table '{}': {}", named, err);
				self.main_log.log(&told);
				None
			}
		};
		match table {
			Some(table) if table.sound(TABLE_LOOKS, time::now()) => {
				if !table.is_empty() {
					let told = format!(
						"Work table read in {:.1} s: {} items, {}, from '{}'",
						began.elapsed().as_secs_f64(),
						display::commas(table.len()),
						display::size(table.len() * table::ITEM as u64),
						named
					);
					self.main_log.log(&told);
				}
				(table, false)
			}
			Some(_) => {
				let told = format!(
					"The work table '{}' is not as it is made: it is made again",
					named
				);
				self.main_log.log(&told);
				(Table::new(work), true)
			}
			None => (Table::new(work), true),
		}
	}

	/// Makes the items that `table` has not, until it has
	/// `2^log_items`: and keeps them in the file `kept` as they are
	/// made, which is written from its beginning if `anew`. How far it
	/// has come is told of as it goes, which is some minutes for a
	/// table of the chain's size. If the file cannot be written, that
	/// is told of, and the table is made all the same.
	fn table_grow(&mut self, table: &mut Table, kept: &Path, anew: bool, log_items: u32) {
		let (began, named) = (Instant::now(), kept.display());
		let (had, most) = (table.len(), 1u64 << log_items);
		let size = display::size(most * table::ITEM as u64);
		let mut told = format!(
			"Making the work table: {} items, {}",
			display::commas(most),
			size
		);
		if had > 0 {
			told += &format!(", of which {} are made", display::commas(had));
		}
		self.main_log
			.log(&format!("{}: no block is mined until it is made", told));
		let log = &mut self.main_log;
		let mut file = match table::keep(kept, table, anew) {
			Ok(file) => Some(file),
			Err(err) => {
				log.log(&format!(
					"Cannot keep the work table in '{}': {}",
					named, err
				));
				None
			}
		};
		let mut last = Instant::now();
		let made = |run: &[u8], so_far: u64| -> Result<(), ()> {
			if let Some(Err(err)) = file.as_mut().map(|file| file.write_all(run)) {
				log.log(&format!(
					"Cannot keep the work table in '{}': {}",
					named, err
				));
				file = None;
			}
			if last.elapsed() >= TABLE_TOLD && so_far < most {
				log.log(&format!("Work table: {}% made", 100 * so_far / most));
				last = Instant::now();
			}
			Ok(())
		};
		let _ = table.grow(log_items, made);
		// What was written is on the disk before it is said to be.
		let synced = file.as_ref().map(File::sync_all);
		let how = match synced {
			Some(Ok(())) => format!("kept in '{}'", named),
			Some(Err(err)) => format!("not kept in '{}': {}", named, err),
			None => String::from("not kept"),
		};
		let told = format!(
			"Work table made in {:.1} s: {} items, {}, {}",
			began.elapsed().as_secs_f64(),
			display::commas(table.len()),
			size,
			how
		);
		self.main_log.log(&told);
	}

	/// What the thread that mines does, for ever, while the node is to
	/// mine: makes a block after the last of the chain, which pays what
	/// a block is given to the key whose hash is `to`, and searches for
	/// a nonce that meets its target. It holds the chain only to make
	/// the block and to look whether the chain has moved on, and not
	/// while it searches. A block that it finds is taken as any other
	/// is, kept, and told of.
	///
	/// If blocks are to have proofs, the block's is made beside the
	/// search, by a thread of its own: it is of the block and not of
	/// its header, so it does not wait for the nonce. A nonce that is
	/// found first waits for it. One proof is made at a time: when the
	/// chain moves on, the proof that is being made is waited for all
	/// the same, and then thrown away.
	///
	/// A block's proof is made of leaves, one after another, and a
	/// block that is full would be of very many. So the miner takes
	/// no more of the pool for a block than leaves a proof of
	/// `leaves` leaves at the most, with the transaction that pays it
	/// ([`Proofs::room`]): which is its own choice of how long a proof
	/// is to take, and no rule of what a block may be.
	///
	/// It mines no block above the height `most`, if it is given.
	/// Mines, to the key `to`, with the table of the work kept at `kept`,
	/// blocks of `leaves` leaves at the most: none above the height `most`,
	/// if one is said, and, of `pace`, none until so many milliseconds
	/// after the pool first holds a transaction, and none sooner than so
	/// many after the last that it mined, if those are said.
	#[allow(clippy::type_complexity)]
	fn mine(
		mut self,
		to: Option<[u8; 32]>,
		kept: &Path,
		leaves: usize,
		(most, pace): (Option<u32>, (Option<u64>, Option<u64>)),
	) {
		let began = Instant::now();
		let (mut mined, mut first): (Option<Instant>, Option<Instant>) = (None, None);
		let (after, every) = pace;
		let soon = |since: Instant, ms: Option<u64>| {
			ms.is_some_and(|ms| since.elapsed() < Duration::from_millis(ms))
		};
		// (A miner that keeps a pace says what its pool holds, every ten
		// seconds: for whoever measures what the pool does as blocks come
		// and do not.)
		let mut pool_told = began;
		let Some(shared) = self.chain.clone() else {
			return;
		};
		// The table of the work, which a miner tries each nonce by:
		// read from its file, if it was kept, and made as far as it
		// is wanted before any block is mined. A table that is found
		// to be wrong is not used again, and the work is then done as
		// it is checked, each item made.
		let work = chained(&shared).chain.network().work;
		let next = |shared: &Shared| chained(shared).chain.height().saturating_add(1);
		let (mut table, mut anew) = self.table_read(kept, &work, work.log_items_at(next(&shared)));
		let mut wrong = false;
		let mut number = 0u64;
		let spacing = chained(&shared).chain.network().schedule.spacing;
		let mut hold_off = sync::HoldOff::new(spacing);
		while !self.quit.load(Ordering::Relaxed) {
			// A thread of the node does not end: while it is not to
			// mine, it waits, and says that it does.
			if (after.is_some() || every.is_some())
				&& pool_told.elapsed() >= Duration::from_secs(10)
			{
				let (count, bytes, (evicted, full)) = {
					let guard = chained(&shared);
					(guard.pool.len(), guard.pool.bytes(), guard.pool.crowded())
				};
				self.main_log.log(&format!(
					"Pool: {} transactions, {} bytes; {} let go for room, {} not taken for want of it",
					display::commas(count as u64),
					display::commas(bytes as u64),
					display::commas(evicted),
					display::commas(full)
				));
				pool_told = Instant::now();
			}
			let (behind, own) = {
				let mut guard = chained(&shared);
				guard.idle = !guard.mines();
				// (As seldom as a second: it is told to mine by whoever
				// is at the prompt, who does not wait on it.)
				if !guard.mines() {
					drop(guard);
					thread::sleep(Duration::from_secs(1));
					continue;
				}
				// Nor above the height that it is to mine to; nor sooner
				// than it is to.
				if first.is_none() && !guard.pool.is_empty() {
					first = Some(Instant::now());
				}
				let waits = after.is_some() && first.is_none_or(|at| soon(at, after));
				let early = waits || mined.is_some_and(|at| soon(at, every));
				if early || most.is_some_and(|most| guard.chain.height() >= most) {
					drop(guard);
					thread::sleep(Duration::from_millis(100));
					continue;
				}
				// Nor while much of what the last blocks did is yet to be
				// kept: a block made now would be one more whose changes
				// are in mind, and where the state is slow to be kept
				// there would be no end to them.
				self.rebase(&mut guard.chain);
				if guard.chain.waits_to_be_kept() {
					drop(guard);
					thread::sleep(Duration::from_millis(100));
					continue;
				}
				(
					guard.sync.behind(&guard.chain, time::now()),
					guard.chain.height(),
				)
			};
			// Nor while the outputs it is to begin from are coming; nor,
			// for a while, while the blocks of a chain ahead of its own
			// are ([`sync::HoldOff`]).
			let ahead = match behind {
				sync::Behind::State => {
					thread::sleep(Duration::from_millis(100));
					continue;
				}
				sync::Behind::Blocks { best, height } => Some((best, height)),
				sync::Behind::No => None,
			};
			let asked = hold_off.ask(ahead.is_some(), own, time::now());
			match (asked, ahead) {
				(sync::Now::Wait { first }, Some((best, height))) => {
					if first {
						self.main_log.log(&format!(
							"Not mining: a chain ahead is coming in, to block {} ({})",
							display::commas(u64::from(height)),
							display::hex(&best[..4])
						));
					}
					thread::sleep(Duration::from_millis(100));
					continue;
				}
				(sync::Now::MineAnyway { first: true }, Some((best, height))) => {
					self.main_log.log(&format!(
						"Mining again: the blocks of the chain ahead, to block {} ({}), have not \
						 come in {}",
						display::commas(u64::from(height)),
						display::hex(&best[..4]),
						display::age(hold_off.limit())
					));
				}
				_ => {}
			}
			// More items first, if the next block is of an epoch that
			// the table has not the items for.
			let wanted = work.log_items_at(next(&shared));
			if !wrong && !table.holds(wanted) {
				self.table_grow(&mut table, kept, anew, wanted);
				anew = false;
				continue;
			}
			// What the block pays: a key of the wallet's made for this
			// block alone, and its memo; or with no wallet, what nobody
			// has the key of, which is the node's own id. (Or the key
			// that a test holds the secret of.)
			let to = match (&to, &self.wallet) {
				(Some(to), _) => (*to, [0; MEMO]),
				(None, Some(wallet)) => purse(wallet).mined_to(),
				(None, None) => (*self.peers.id(), [0; MEMO]),
			};
			// The chain is held for as long as it takes to copy out
			// its last block, with what the pool has for the next:
			// the block is made with it let go.
			let (tip, body, was, own) = {
				let mut guard = chained(&shared);
				self.rebase(&mut guard.chain);
				// The transactions of the pool, as far as a block of
				// this miner's has room.
				let inputs = INPUTS_A_LEAF.saturating_mul(leaves);
				let mut body = guard.pool.chosen(inputs, body::MOST - REWARD_ROOM);
				// Not one of the wallet's own that no relay has told of yet
				// ([`Publishing`]): a block of this node's would be the first
				// that had it, and say whose it is.
				body.retain(|transaction| !guard.publishing.contains_key(&transaction.id()));
				let chain = &guard.chain;
				let own = *guard.aux.own();
				(chain.tip(), body, chain.held(&chain.best()), own)
			};
			let made = {
				// With them, one that pays out what a block is given,
				// and what those leave.
				let (body, pays) = filled(&tip, body, to, leaves);
				// (They are the pool's, whose signatures were checked
				// when it took them, and the miner's own, which has
				// none.)
				// Its miner's bytes are the root of the node's leaves.
				let aux = auxiliary::root(&own);
				let block = tip.build_signed(body, time::now() / 1000, aux).ok();
				// What the proof is made from, if there is to be one:
				// the outputs as they are, the header before, and the
				// proof that the block before has, read from where
				// that block is.
				let was = was.and_then(|held| match held {
					Held::Bytes(bytes) => Some(bytes),
					Held::Kept(blocks) => blocks.block(&tip.best()),
				});
				let was = was.and_then(|bytes| body::unpack(&bytes));
				let was = was
					.map(|(_, proof)| proof)
					.filter(|proof| !proof.is_empty());
				let proofs = tip
					.proofs()
					.map(|proofs| (proofs, tip.outputs().clone(), tip.names().clone(), was));
				block.map(|block| (block, tip.target(), tip.work(), *tip.last(), proofs, pays))
			};
			let Some((mut block, target, work, before, proofs, pays)) = made else {
				// A block that cannot be made is one whose transactions
				// no longer hold together: the pool is gone through,
				// and another is made.
				let mut guard = chained(&shared);
				let Chained { chain, pool, .. } = &mut *guard;
				pool.settle((chain.outputs(), chain.names()), chain.height() + 1);
				drop(guard);
				thread::sleep(Duration::from_secs(1));
				continue;
			};
			let proving = proofs.map(|(proofs, outputs, names, was)| {
				let body = block.body.clone();
				thread::spawn(move || {
					let began = Instant::now();
					let proof = proofs.make(&outputs, &names, &before, &body, was.as_deref());
					(proof, began.elapsed())
				})
			});
			// Until a nonce is found, or the chain has another last
			// block. A block that has been searched for a while is
			// given a later time, and searched for on.
			let mut since = Instant::now();
			let found = loop {
				// By the table, many nonces at once: and one that it
				// finds is made sure of without it. Without the
				// table, or for a block that it has not the items
				// for, each item is made.
				let by_table = (!wrong).then_some(&table);
				let header = &mut block.header;
				let tried = by_table
					.and_then(|table| table.search(&work, &target, header, number, TRIES_BY_TABLE));
				let (mut found, tries) = match tried {
					Some(found) => (found, TRIES_BY_TABLE),
					None => {
						let found = chain::search(&work, &target, header, number, TRIES_AT_ONCE);
						(found, TRIES_AT_ONCE)
					}
				};
				number = number.wrapping_add(tries);
				if found && tried.is_some() && !worked(&work, &target, header) {
					let told = format!(
						"The work table '{}' is wrong, and is used no more: take it away to have it made again",
						kept.display()
					);
					self.main_log.log(&told);
					(wrong, found) = (true, false);
				}
				let guard = chained(&shared);
				let on = guard.mines() && guard.chain.best() == block.header.before;
				if found || !on {
					break found && on;
				}
				if since.elapsed() >= MINE_FOR {
					block.header.time = block.header.time.max(time::now() / 1000);
					since = Instant::now();
				}
			};
			// The proof is waited for, whatever came of the search.
			let proof = match proving {
				Some(proving) => proving.join().ok().map(|(proof, took)| (proof, Some(took))),
				None => Some((Some(Vec::new()), None)),
			};
			if !found {
				continue;
			}
			let Some((Some(proof), took)) = proof else {
				self.main_log
					.log("A block that was mined could not be proven");
				continue;
			};
			let now = time::now();
			// The proof is checked, where it is this thread's to
			// check, before the chain is taken: and the header's work
			// was done in finding it.
			let proofs = chained(&shared).chain.proofs();
			let held = proofs.and_then(|proofs| proofs.verify(&block.header, &proof));
			if held == Some(false) {
				self.main_log
					.log("A block that was mined has a proof that does not hold");
				continue;
			}
			// And its header's work is done again, as any header's
			// is that is given to the chain: before it is given.
			let worked = (block.header.id(), block.header.worked(&work));
			// What the block is, as it is sent and kept: what it spends,
			// makes and names, and its proof, which stands for the
			// rest of its transactions.
			let body = Body::of(&block.body);
			// And the block is applied to a copy of the chain's
			// state, where its proof was checked here: for the chain
			// to take for its own, if it is still at the block
			// before. What is to be given and kept is copied out
			// before the chain is taken, too.
			let ahead = Some(()).filter(|()| held == Some(true)).and_then(|()| {
				let tip = {
					let mut guard = chained(&shared);
					self.rebase(&mut guard.chain);
					guard.chain.tip()
				};
				tip.ahead(&block.header, &body)
			});
			let packed = body::pack(&body, &proof);
			let given = proof.clone();
			let taken = {
				let mut guard = chained(&shared);
				// A block found once the node was told to mine no more is
				// let go: from then on, the chain has nothing more of this
				// miner's.
				if !guard.mines() {
					continue;
				}
				let Chained { chain, aux, .. } = &mut *guard;
				if let Some(ahead) = ahead {
					chain.ahead(ahead);
				}
				chain.worked(vec![worked]);
				let header = chain.take_header(&block.header, now / 1000);
				let taken = header.and_then(|id| {
					let moved = chain.take_block(&id, body, given)?;
					match chain.awaits(&id) {
						true => Ok((id, chain.verified(&id, &proof, true)?)),
						false => Ok((id, moved)),
					}
				});
				// The block is to be kept, and then what it did to the
				// state: asked for while the chain is had, so that
				// they are kept in the order that the chain came to
				// them.
				if let Ok((id, _)) = &taken {
					self.updates.keep(Keep::Header(block.header));
					self.updates.keep(Keep::Body(*id, packed));
					// With the leaves it was made with, if it has any.
					if let Some(leaves) = aux.mined(id, &own) {
						self.updates.keep(Keep::Leaves(*id, leaves));
					}
				}
				for change in chain.changes() {
					self.updates.keep(Keep::State(change));
				}
				taken
			};
			match taken {
				Ok((id, moved)) => {
					mined = Some(Instant::now());
					let height = display::commas(u64::from(block.header.height));
					let mut told = format!("Mined block {}: {}", height, display::hex(&id[..8]));
					let count = block.body.len().saturating_sub(1);
					if count > 0 {
						told += &format!(", {} transactions", display::commas(count as u64));
					}
					if pays.0 > 0 {
						let (amount, position) = (display::commas(pays.0), display::commas(pays.1));
						told += &format!(", pays {} at position {}", amount, position);
					}
					if let Some(took) = took {
						let size = display::size(proof.len() as u64);
						told += &format!(", proven in {:.1} s, {}", took.as_secs_f64(), size);
					}
					self.main_log.log(&told);
					if moved {
						self.moved(&self.peers.reachable(), now);
					}
				}
				Err(invalid) => {
					let told = format!("A block that was mined was not taken: {:?}", invalid);
					self.main_log.log(&told);
				}
			}
		}
	}

	/// Tells the peer at `peer`, which has just come to be one, what the
	/// chain is at and what the pool has, at once ([`Sync::greet`]): so
	/// that a node that starts behind asks for what it lacks at once.
	fn greet(&mut self, peer: SocketAddr) {
		let Some(shared) = self.chain.clone() else {
			return;
		};
		let reachable = self.peers.reachable();
		let Some(echo) = sync::echo(&reachable, &peer) else {
			return;
		};
		let send = {
			let mut guard = chained(&shared);
			let Chained {
				chain, sync, pool, ..
			} = &mut *guard;
			sync.greet(chain, pool, (peer, echo), time::now())
		};
		for (to, message) in &send {
			self.send(*to, message);
		}
	}

	/// Does what `outcome` says is to be done about the message that
	/// `request` is the request for, and notes on it what was done.
	fn act(&mut self, request: &mut Request, outcome: Outcome) {
		// A peer that has just come to be one is told where the chain is:
		// and so is one that asks for the peers this node knows, as a
		// node does that has just come to this one, which may be a peer
		// already that was stopped and started again, and is behind. It
		// is told after what `outcome` says to send, which may be what
		// has this node heard there.
		let mut greet = None;
		if let Some(confirmed) = outcome.confirmed {
			if confirmed.new || confirmed.asking {
				greet = Some(confirmed.addr);
			}
			request.proved = Some(if confirmed.new {
				Proved::New
			} else {
				Proved::Seen
			});
			if confirmed.new {
				let id = display::hex(&confirmed.peer.id[..8]);
				let told = format!("Peer {} connected: node {}", confirmed.addr, id);
				self.main_log.log(&told);
			}
			// It is put in the store when it is new, and now and then
			// after. With no thread that writes, the node is stopping.
			if outcome.save {
				self.updates
					.send(Update::Peer(confirmed.addr, confirmed.peer));
			}
		}
		// One that came before may have had to make room for it among
		// the peers.
		if let Some((addr, peer)) = &outcome.dropped {
			let id = display::hex(&peer.id[..8]);
			let told = format!("Peer {} disconnected to make room: node {}", addr, id);
			self.main_log.log(&told);
		}
		// And one that is in the store, and has not answered for longer
		// than any other, may have to make room for it there.
		if let Some(addr) = outcome.forget {
			let told = format!("Peer {} forgotten: the store is full", addr);
			self.main_log.log(&told);
			self.updates.send(Update::Forget(addr));
		}
		for (to, message) in &outcome.send {
			if let Some(bytes) = self.send(*to, message) {
				request.replied(message.name(), bytes);
			}
		}
		if let Some(addr) = greet {
			self.greet(addr);
		}
	}

	/// Sends `message` to the node at `to`, and returns how many bytes
	/// were sent. That it cannot be sent there is no error of this node:
	/// it is logged, where `debug` is set, and nothing is returned.
	fn send(&mut self, to: SocketAddr, message: &Message) -> Option<usize> {
		// A part of what a peer asked for, and the headers that it asked
		// for, wait their turn: or are not sent, if too much waits
		// ([`crate::serve`]).
		let paced = match message {
			Message::Part { tag, .. } => Some(*tag),
			// (All the headers that a peer is sent are one job of its
			// line: a peer asks in a few bytes for many datagrams of them.)
			Message::Headers { .. } => Some(HEADERS_TAG),
			_ => None,
		};
		if let (Some(tag), Some(serving)) = (paced, &self.serving) {
			let tag = &tag;
			let bytes = message.encode();
			let length = bytes.len();
			let taken = serving
				.serve
				.lock()
				.unwrap_or_else(PoisonError::into_inner)
				.offer(to, *tag, bytes);
			if !taken {
				self.log_debug(|| format!("{} to {} not sent: too much waits", message.name(), to));
				return None;
			}
			self.timer.waits();
			self.log_debug(|| format!("{} to {}, in its turn", message.name(), to));
			return Some(length);
		}
		match self.socket.send_to(&message.encode(), to) {
			Ok(bytes) => {
				self.log_debug(|| format!("{} to {}", message.name(), to));
				Some(bytes)
			}
			Err(err) => {
				self.stats.send_error();
				self.log_debug(|| format!("{} to {} not sent: {}", message.name(), to, err));
				None
			}
		}
	}

	/// Sends the parts that peers asked for whose turn has come
	/// ([`Serve::next`]), by the time since `started`: so many at the
	/// most, so that whoever sends them looks to what else it does
	/// between. How long it is until the next is due, in microseconds:
	/// nothing, if none waits.
	fn serve_parts(&self, started: Instant) -> Option<u64> {
		let serving = self.serving.as_ref()?;
		for _ in 0..SERVED_AT_ONCE {
			let mut serve = serving.serve.lock().unwrap_or_else(PoisonError::into_inner);
			let now = started.elapsed().as_micros() as u64;
			let Some((to, bytes)) = serve.next(now) else {
				return serve.wait(now);
			};
			drop(serve);
			if self.socket.send_to(&bytes, to).is_err() {
				self.stats.send_error();
			}
		}
		Some(0)
	}

	/// What the thread that keeps the time does, for ever. Every second,
	/// what is to be done every so often ([`Listener::tick`]). Between
	/// one second and the next, what is asked of the peers is looked at
	/// when it is due ([`sync::Sync::due`]), so that parts which did not
	/// come are asked for again in a fraction of a second: and the
	/// parts that peers asked for are sent, each in its turn. It sleeps
	/// until the first of those is due, and is woken before by a thread
	/// that took a datagram, or has a part wait ([`Timer`]): so a node
	/// that nothing is asked of, and that asks for nothing, wakes once a
	/// second.
	///
	/// When the node is to stop, it has each of the `listeners` threads
	/// that wait on the socket look, by a datagram of nothing sent to
	/// the node itself: they wait for as long as none comes.
	fn keep_time(mut self, listeners: usize) {
		let started = Instant::now();
		// The second that is next to be ticked for, counted from when
		// the node began: one that was missed, the work having taken
		// too long, is passed over.
		let mut second = 0;
		// When what is asked of the peers is next to be looked at, and
		// when it last was: not more often than every so often
		// ([`sync::PACE`]), however often a datagram comes.
		let pace = Duration::from_millis(sync::PACE);
		let (mut due, mut paced): (_, Option<Instant>) = (Some(started), None);
		while !self.quit.load(Ordering::Relaxed) {
			if started.elapsed().as_secs() >= second {
				self.tick(time::now());
				second = started.elapsed().as_secs() + 1;
				(due, paced) = (Some(Instant::now()), None);
			}
			let looks = |due: Option<Instant>, paced: Option<Instant>| {
				due.map(|due| paced.map_or(due, |paced| due.max(paced + pace)))
			};
			if looks(due, paced).is_some_and(|looks| looks <= Instant::now()) {
				// (Told from now on of what changes it: which is looked
				// at when it is next time to look.)
				self.timer.listening.store(true, Ordering::Relaxed);
				let now = time::now();
				let next = self.pace(now);
				let looked = Instant::now();
				due = next.map(|next| looked + Duration::from_millis(next.saturating_sub(now)));
				paced = Some(looked);
			}
			let parts = self.serve_parts(started);
			let ticks = started + Duration::from_secs(second);
			let serves = parts.map(|wait| Instant::now() + Duration::from_micros(wait.max(50)));
			let until = [looks(due, paced), serves].into_iter().flatten().min();
			let (asked, _) = self
				.timer
				.sleep(until.map_or(ticks, |until| until.min(ticks)));
			if asked {
				due = Some(Instant::now());
			}
			if self.timer.hurried.swap(false, Ordering::Relaxed) {
				self.tick(time::now());
			}
		}
		// (To this machine, at the port that the node listens on: or to
		// the address itself, where it listens on one.)
		if let Ok(mut at) = self.socket.local_addr() {
			if at.ip().is_unspecified() {
				at.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
			}
			for _ in 0..listeners {
				let _ = self.socket.send_to(&[], at);
			}
		}
	}

	/// Looks at what is being asked of the peers, at the time `now`:
	/// what is waited for no longer is asked for again
	/// ([`sync::Sync::pace`]). When it is next to be looked at
	/// ([`sync::Sync::due`]): nothing, if not until something comes.
	fn pace(&mut self, now: u64) -> Option<u64> {
		let shared = self.chain.clone()?;
		let reachable = self.peers.reachable();
		let (outcome, begun, due) = {
			let mut guard = chained(&shared);
			let Chained { chain, sync, .. } = &mut *guard;
			self.rebase(chain);
			self.staged(sync);
			let mut outcome = sync.pace(chain, &reachable, now);
			let begun = self.keep(&mut outcome);
			(outcome, begun, sync.due(now))
		};
		self.tell_begun(begun);
		self.follow(None, outcome, &reachable, now);
		due
	}

	/// Does what is to be done every so often, at the time `now`. All of
	/// it is quick, and none of it waits for the disk: what is to be
	/// written is handed to the thread that writes.
	fn tick(&mut self, now: u64) {
		// The peers: those that are due are tried, those that are quiet
		// are asked whether they are there, and those that have not been
		// for too long are peers no more.
		let tick = self.peers.tick(now);
		for (to, message) in &tick.send {
			self.send(*to, message);
		}
		for (addr, peer) in &tick.dropped {
			let id = display::hex(&peer.id[..8]);
			let told = format!("Peer {} disconnected: node {}", addr, id);
			self.main_log.log(&told);
		}
		// The anchors, when they are others than they were, are put in
		// the store.
		if let Some(anchors) = tick.anchors {
			self.updates.send(Update::Anchors(anchors));
		}
		// And those that were peers and have not been seen for too long
		// are forgotten: they are taken out of the store.
		for addr in &tick.forgotten {
			let age = display::age(self.peer_max_age);
			let told = format!("Peer {} forgotten: not seen for {}", addr, age);
			self.main_log.log(&told);
			self.updates.send(Update::Forget(*addr));
		}
		// The generator of random bytes has more from the system mixed
		// in, when it is time. It is no worse off for the system having
		// nothing to give, but it is told of.
		if let Err(e) = random::refresh(now) {
			let told = format!("Could not refresh the random generator: {}", e);
			self.main_log.log(&told);
		}
		// The chain: the peers are told of it now and then, what was
		// asked of them and has not come is asked for again, and the
		// blocks that are wanted are asked for.
		if let Some(shared) = self.chain.clone() {
			let reachable = self.peers.reachable();
			self.subnames(&shared, &reachable, now);
			self.keep_pool(&shared, now);
			let (outcome, begun, leaves) = {
				let mut guard = chained(&shared);
				let Chained {
					chain,
					sync,
					pool,
					aux,
					consensus,
					publishing,
					..
				} = &mut *guard;
				self.rebase(chain);
				self.staged(sync);
				sync.withheld = publishing.keys().copied().collect();
				let mut outcome = sync.tick(chain, pool, &reachable, now);
				// A node that is behind tells how far it has come, every
				// so often: the headers, and the outputs that it is to
				// begin from, may be long in coming, with no block
				// taken meanwhile to tell of.
				if let Some(progress) = sync.progress(chain, now) {
					for told in progress_lines(&progress) {
						self.main_log.log(&told);
					}
				}
				// What has waited in the pool too long is let go.
				let expired = pool.expire(now / 1000);
				if !expired.is_empty() {
					let count = display::commas(expired.len() as u64);
					let told =
						format!("Pool let go of {} transactions that waited too long", count);
					self.main_log.log(&told);
				}
				let begun = self.keep(&mut outcome);
				// The leaves of the last blocks that the node has not
				// are asked for; and its own, if they were set, kept.
				let leaves = aux.wanted(chain, &reachable, now);
				if let Some(own) = aux.unsaved() {
					self.updates.keep(Keep::OwnLeaves(own));
				}
				// The votes are followed: the files that came are kept,
				// those voted for no longer let go, and those that are
				// wanted asked for in turn, as many as there is room for.
				let looked = consensus.look(chain, aux);
				for (hash, bytes) in looked.keep {
					self.updates.keep(Keep::File(hash, bytes));
				}
				for hash in looked.drop {
					self.updates.keep(Keep::Unfile(hash));
				}
				for hash in looked.wanted.iter().take(crate::sync::FILES_MOST) {
					let times = consensus.times_asked(hash);
					let asked = sync.fetch_file(&reachable, hash, times, now);
					if !asked.send.is_empty() {
						consensus.asked(hash);
					}
					outcome.send.extend(asked.send);
				}
				// The relay lets go of what is old, and of the wallets at the
				// ends of ways that are no more; the ways of onion mode are
				// looked to; and the wallet says where it is, and goes on
				// with its payments: to the seeds that it is reached at that
				// are peers now, which are all that can be told, and to the
				// relays it is reached at, by ways.
				let peers: Vec<SocketAddr> = reachable.iter().map(|(at, _)| *at).collect();
				let (republished, given_up) = Self::republish(&mut guard, now);
				let relays = guard.onion_relays();
				let unresolved = guard.unresolved(now);
				// Where the wallet is reached: for its id, and for each name
				// under a name that it holds.
				let ids: Vec<Digest> = match guard.online.as_ref() {
					Some(online) => [online.id()]
						.into_iter()
						.chain(online.names().copied())
						.collect(),
					None => Vec::new(),
				};
				let (mut by_ways, mut nodes) = (Vec::new(), Vec::new());
				for id in ids {
					let (ways, direct) = guard.own_points(&id, &peers);
					for point in ways {
						nodes.push((point.1, id));
						if !by_ways.contains(&point) {
							by_ways.push(point);
						}
					}
					nodes.extend(direct.into_iter().map(|at| (at, id)));
				}
				let Chained {
					chain,
					sync,
					relay,
					online,
					routed,
					relay_key,
					handshakes,
					aside,
					resolved: looked_up,
					..
				} = &mut *guard;
				// (Noted as looked up now, so that it is not again while it
				// is: what it was found at before is kept meanwhile.)
				for name in &unresolved {
					looked_up.entry(name.clone()).or_insert((None, now)).1 = now;
				}
				let acts = relay
					.as_mut()
					.map_or_else(Vec::new, |relay| relay.tick(now));
				if !acts.is_empty() {
					self.log_debug(|| format!("relay: in time: {}", acted(&acts)));
				}
				if let Some(relay) = relay.as_mut() {
					relay.ways_gone(|way| !routed.holds(way));
					// (And of names under names whose name went to another.)
					let values =
						|name: &Name| chain.names().record(name).map(|record| record.value);
					relay.unbound(&values);
				}
				let plan = Plan {
					relays: &relays,
					sessions: &by_ways,
					peers: &peers,
					own: relay_key
						.as_ref()
						.map(|key| sealed::id_of(key.public_key())),
					spares: online.is_some(),
				};
				let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
				let mut random = chance;
				let mut ctx = Ctx {
					handshakes: handshakes.as_ref(),
					listed: &listed,
					chance: &mut random,
				};
				let mut moved = routed.keep(&plan, &mut ctx, now);
				let unpeered = routed.unpeered();
				moved.extend(republished);
				let (outs, mut events) = match online.as_mut() {
					Some(online) => online.tick(&nodes, now, &mut chance),
					None => (Vec::new(), Vec::new()),
				};
				let values = |name: &Name| chain.names().record(name).map(|record| record.value);
				let through = Through {
					sync,
					relay,
					online,
					routed,
					handshakes,
					aside,
					relays: &relays,
					values: &values,
				};
				let (wallets, more) = said(through, &reachable, (outs, acts), moved, now);
				events.extend(more);
				drop(guard);
				for told in given_up {
					self.tell(&told);
				}
				// (A way waits, rather than begin at a relay that knows the
				// wallet: which is said once, as it begins to.)
				if let Some(count) = unpeered {
					let told = format!(
						"Ways wait for a relay to be a peer: none of the {} listed relays that may be first on them is connected",
						count
					);
					self.main_log.log(&told);
				}
				// The relays are to be peers, as the seeds are: what goes
				// along a way goes from one peer to the next. And a relay
				// known by a name is looked up: and again now and then. (One
				// that was found and is not now is where it was.)
				let addrs: Vec<SocketAddr> = relays.iter().map(|relay| relay.1).collect();
				self.peers.seed(&addrs);
				for name in unresolved {
					let shared = Arc::clone(&shared);
					let looking = thread::Builder::new().name(String::from("relays"));
					let _ = looking.spawn(move || {
						let found = resolved(&name)
							.ok()
							.and_then(|addrs| addrs.first().copied());
						chained(&shared).found_at(name, found, now);
					});
				}
				(outcome, begun, (leaves, looked.said, wallets, events))
			};
			self.tell_begun(begun);
			self.follow(None, outcome, &reachable, now);
			let (leaves, said, wallets, events) = leaves;
			for (to, message) in leaves.iter().chain(&wallets) {
				self.send(*to, message);
			}
			for told in &said {
				self.main_log.log(told);
			}
			self.wallet_events(&shared, &reachable, events);
		}
		// What else is to be done every so often goes here.
	}

	/// Where `debug` is set, writes the line that `text` makes to the
	/// main log, after the name of the thread.
	fn log_debug(&mut self, text: impl FnOnce() -> String) {
		if self.debug {
			let told = format!("{}: {}", self.name, text());
			self.main_log.log_all(&told);
		}
	}
}

/// The long scenarios of nodes as they are run, in a file of their own.
#[cfg(test)]
#[path = "scenarios.rs"]
mod scenarios;

/// What a node of a dev network does that no other node does, in a file
/// of its own: only in a build with the `dev` feature.
#[cfg(any(test, feature = "dev"))]
#[path = "devnode.rs"]
mod devnode;

#[cfg(test)]
mod test {
	use crate::auxiliary;
	use crate::backend::FileBackend;
	use crate::body::{self, Body};
	use crate::chain::test::Stamped;
	use crate::chain::{self, COIN, Chain, Network, Proofs};
	use crate::config::NodeConfig;
	use crate::consensus;
	use crate::console;
	use crate::display;
	use crate::error::{Code, Error};
	use crate::hash::Digest;
	use crate::header::Header;
	use crate::kept::{self, Kept};
	use crate::logger::Config;
	use crate::message::{self, Message};
	use crate::name::{Name, Op, REVEAL_FROM, Record};
	use crate::names::Names;
	use crate::outputs::Outputs;
	use crate::payment::{Input, MEMO, Output, Transaction, commitment};
	use crate::peers::{self, Outcome, Peer, Peers};
	use crate::policy::{Condition, Policy, Shown, Spend};
	use crate::pool::{Pool, Unwanted};
	use crate::request::{self, Request};
	use crate::server::{
		Chained, Listener, MainLog, READ_BURST, SERVED_BYTES, STORE_FILE, Served, Server, Shared,
		Update, Waiting, came, chained, coloured, filled, painted, points_of, purse, resolve_due,
		start, store_full_line, updates, worked, write,
	};
	use crate::signature::{PLAIN, Public, Secret};
	use crate::stats::Stats;
	use crate::store::Store;
	use crate::sync::{self, Keep, Sync};
	use crate::table::{self, Table};
	use crate::target::{Schedule, Target};
	use crate::time;
	use crate::wallet::{Fee, Wallet};
	use crate::work::Params;
	use std::fs;
	use std::io::{self, ErrorKind, Write};
	use std::net::{SocketAddr, UdpSocket};
	use std::path::{Path, PathBuf};
	use std::sync::atomic::{AtomicBool, Ordering};
	use std::sync::mpsc;
	use std::sync::{Arc, Mutex};
	use std::thread::{self, sleep};
	use std::time::{Duration, Instant};

	/// The lines of the log at `path` that a thread of the server wrote
	/// of a datagram, each from the number of its thread on.
	fn datagrams(path: &Path) -> Vec<String> {
		let s = fs::read_to_string(path).unwrap();
		s.lines()
			.filter_map(|line| line.split_once("] thread "))
			.map(|(_, rest)| String::from(rest))
			.collect()
	}

	/// An empty directory for the test of this name.
	fn fresh(test: &str) -> PathBuf {
		let dir = crate::testing::scratch(test);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		dir
	}

	/// A configuration that listens on a port of this machine that is
	/// free.
	pub(super) fn local() -> NodeConfig {
		NodeConfig {
			listener: "127.0.0.1:0".parse().unwrap(),
			threads: 2,
			// The nodes of a test are all at the one address.
			max_peers_per_host: 8,
			// What is to be put in the store is, without waiting.
			peer_store_interval: 0,
			// The nodes of the tests have no wallet, but those that say
			// so: a key takes a while to make. What it has is spent once
			// it is in a block.
			no_wallet: true,
			min_confirmations: 1,
			// The nodes of the tests do not mine, but those that say so,
			// and their blocks have no proofs, but where a test gives
			// them some.
			no_mine: true,
			no_proofs: true,
			..NodeConfig::default()
		}
	}

	/// Waits until `done` is true, and for no more than five seconds.
	/// How long a test waits for what is to come before it fails: long,
	/// as it is waited for no longer than it takes to come, and what
	/// runs the tests may be slow, or busy with others.
	/// (And longer in a build that counts what the tests run, where a
	/// signature is many times as long to make.)
	const PATIENCE: Duration = Duration::from_secs(if cfg!(coverage) { 240 } else { 60 });

	fn wait(done: impl Fn() -> bool) -> bool {
		let deadline = Instant::now() + PATIENCE;
		while !done() && Instant::now() < deadline {
			sleep(Duration::from_millis(5));
		}
		done()
	}

	/// A server that runs, for the tests to ask.
	pub(super) struct Running {
		pub(super) stopped: mpsc::Receiver<Result<(), Error>>,
		pub(super) peers: Arc<Peers>,
	}

	/// A node that runs with its logs and its store in `dir` and makes
	/// itself known to `seeds`: the server, what it runs with, and the
	/// address it listens on.
	fn node(dir: &Path, seeds: &[SocketAddr]) -> (Server, Running, SocketAddr) {
		node_with(dir, seeds, |_| {})
	}

	/// The same, with `change` made to its configuration.
	fn node_with(
		dir: &Path,
		seeds: &[SocketAddr],
		change: impl FnOnce(&mut NodeConfig),
	) -> (Server, Running, SocketAddr) {
		fs::create_dir_all(dir).unwrap();
		let mut config = local();
		config.peers = seeds.to_vec();
		change(&mut config);
		// (With a log of requests, which a node has only where it is
		// asked for: tests read it.)
		config.request_logs_enabled = true;
		let mut server = Server::new(config, dir.to_path_buf(), dir.to_path_buf());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, peers) = server.run(opened).unwrap();
		(server, Running { stopped, peers }, addr)
	}

	#[test]
	fn server_answers() {
		// Of payments asked of the wallet: those of its open invoices are
		// answered, however many came, and not counted; those of none,
		// so many a minute, and none where only invoices are.
		use super::{Turned, answers};
		use crate::wallet::Invoicing::{Again, Open, Refused};
		let mut of_late = std::collections::VecDeque::new();
		for at in 0..3 {
			assert_eq!(answers(&mut of_late, (3, true), None, at * 1000), Ok(()));
		}
		assert_eq!(
			answers(&mut of_late, (3, true), None, 59_999),
			Err(Turned::Many(3))
		);
		assert_eq!(answers(&mut of_late, (3, true), Some(Open), 59_999), Ok(()));
		assert_eq!(of_late.len(), 3);
		// A minute after the first, there is room again.
		assert_eq!(answers(&mut of_late, (3, true), None, 60_000), Ok(()));
		let mut none = std::collections::VecDeque::new();
		assert_eq!(
			answers(&mut none, (3, false), None, 0),
			Err(Turned::Uninvoiced)
		);
		assert_eq!(answers(&mut none, (3, false), Some(Open), 0), Ok(()));
		assert!(none.is_empty());
		// One of an invoice's number that is to be answered again, as it
		// was, is counted, so many a minute (by its invoice, which the
		// caller gives the count of), even where only invoices are
		// answered; one that is to be refused is refused, and not counted.
		for at in 0..3 {
			let answered = answers(&mut none, (3, false), Some(Again), at);
			assert_eq!(answered, Ok(()));
		}
		let answered = answers(&mut none, (3, false), Some(Again), 10);
		assert_eq!(answered, Err(Turned::Many(3)));
		let answered = answers(&mut none, (3, false), Some(Refused), 10);
		assert_eq!(answered, Err(Turned::Refused));
		assert_eq!(none.len(), 3);
	}

	/// The lines of the main logs in `dir`, rotated or not, that tell of
	/// a payment that came and was not answered.
	fn turned_lines(dir: &Path) -> usize {
		let logs = fs::read_dir(dir).unwrap().flatten();
		let logs = logs.filter(|entry| entry.file_name().to_string_lossy().starts_with("main"));
		logs.map(|entry| fs::read_to_string(entry.path()).unwrap_or_default())
			.map(|text| text.matches("came, and was not answered").count())
			.sum()
	}

	/// A wallet that `many` payments are asked of, by whoever knows its
	/// id, each a slate of its own, where the chain is set by `set`: the
	/// lines told of them in the main log.
	fn turned_told(test: &str, many: usize, set: impl FnOnce(&mut Chained)) -> usize {
		let (dir, mut listener, _) = listening(test, false);
		let shared = listener.chain.clone().unwrap();
		set(&mut chained(&shared));
		listener.wallet = Some(Arc::new(Mutex::new(Wallet::new([1; 16]))));
		let from = SocketAddr::from(([10, 0, 0, 66], 3737));
		let events = (0..many as u32)
			.map(|n| {
				let mut id = [0; 16];
				id[..4].copy_from_slice(&n.to_le_bytes());
				let slate = crate::slate::Slate::begun(id, (5, 1), [2; 32], b"", b"");
				let id = crate::blake3::hash(&id);
				let asked = crate::online::Asked {
					slate,
					reply: Vec::new(),
					id,
					by: from,
				};
				crate::online::Event::Asked(asked)
			})
			.collect();
		listener.wallet_events(&shared, &[], events);
		let told = turned_lines(&dir);
		let _ = fs::remove_dir_all(&dir);
		told
	}

	#[test]
	fn server_uninvoiced_payments_not_each_logged() {
		// Where only invoices are answered, each payment that comes of
		// none is turned away before it is counted: and each was a line in
		// the main log, of whoever knows the wallet's id and cares to seal
		// slates to it. Those lines are not each the sender's to write, or
		// the log is his to fill; so many are told, and no more.
		let many = 1000;
		let told = turned_told("server_uninvoiced_not_each_logged", many, |chained| {
			chained.auto_receive = false;
		});
		assert!(
			told <= crate::server::ASKED_A_MINUTE,
			"{} lines in the main log, of {} payments of no invoice that one sender sent",
			told,
			many
		);
	}

	#[test]
	fn server_too_many_payments_not_each_logged() {
		// Of payments of no invoice, no more are answered in a minute than
		// so many: and each of the rest is turned away, and was a line in
		// the main log. Those lines are not each the sender's to write
		// either.
		let many = 1000;
		let told = turned_told("server_too_many_not_each_logged", many, |chained| {
			chained.asked_most = 0;
		});
		assert!(
			told <= crate::server::ASKED_A_MINUTE,
			"{} lines in the main log, of {} payments, more than were answered, that one sender sent",
			told,
			many
		);
	}

	/// `slate` comes to the wallet of `listener`, sealed to what it
	/// `announced`, of the node at `from` that the wallet is reached at,
	/// as a payer's does: whether that node is told that the wallet took
	/// it, which whoever gave it is then told as passed on.
	fn slate_comes(
		(listener, shared): (&mut Listener, &Shared),
		announced: &[u8],
		slate: &crate::slate::Slate,
		from: SocketAddr,
	) -> bool {
		use crate::online::Out;
		use crate::relay::Notice;
		use crate::sealed;
		let now = time::now();
		let to = sealed::Announced::read(announced, now / 1000).unwrap();
		let reply = crate::mlkem::keygen(&[5; 64]);
		let (kind, body) = (sealed::KIND_SLATE, slate.to_bytes());
		let chance = super::chance().unwrap();
		let bytes = sealed::seal(&to, reply.public_key(), kind, &body, &chance).unwrap();
		let id = sealed::sealed_id(&bytes);
		let (outs, _, events) = {
			let mut guard = chained(shared);
			let Chained { relay, online, .. } = &mut *guard;
			let came = (sync::Object::Sealed, id, bytes, from);
			super::came_whole((relay, online), came, &|_: &Name| None, now)
		};
		listener.wallet_events(shared, &[], events);
		outs.contains(&Out::Notice(from, id, Notice::Taken))
	}

	#[test]
	fn server_slates_of_one_sender_keep_wallet_from_being_paid() {
		// Whoever knows a wallet's address seals slates to it, each of a
		// new id and of no invoice, as many as are answered in a minute:
		// and each is answered, as any payment asked of the wallet is.
		// Then one who would pay the wallet seals a true slate to it,
		// which comes while there is no room: and it ought to be answered,
		// once there is room if not at once; or else not be taken, so that
		// whoever sent it is not told that it was passed on, and may send
		// it again. Taken and never answered, the payer waits for an
		// answer for as long as a message is kept, and gives the payment
		// up: and the room that comes is the first sender's to take, with
		// the next slate that he seals, for as long as he cares to.
		use crate::online::Online;
		use crate::slate::Slate;
		let (dir, mut listener, _) = listening("server_slates_of_one_sender", false);
		let shared = listener.chain.clone().unwrap();
		let wallet = Arc::new(Mutex::new(Wallet::new([1; 16])));
		let mut random = super::chance;
		let online = Online::new(super::signing_key(&wallet), time::now(), &mut random);
		let mut online = online.unwrap();
		// (As a node's wallet: [`Online::defer`].)
		online.defer();
		let announced = online.bound(0).unwrap();
		{
			let mut guard = chained(&shared);
			guard.online = Some(online);
			// (One a minute, as a node may be told: each answer is signed,
			// and the test is to be short.)
			guard.asked_most = 1;
		}
		listener.wallet = Some(wallet.clone());
		let from = SocketAddr::from(([10, 0, 0, 66], 3737));
		let junk = |n: u8| Slate::begun([n; 16], (5, 1), [9; 32], b"", b"");
		let payers = Slate::begun([7; 16], (3, 1), [2; 32], b"", b"");
		// The first sender's slate comes, and is answered: and no more are
		// in this minute.
		slate_comes((&mut listener, &shared), &announced, &junk(1), from);
		assert!(
			purse(&wallet).answered_slate(&[1; 16]),
			"the wallet answered no slate at all"
		);
		// (As if that had been all but a minute ago: so that room comes
		// while the test waits, and not a minute on.)
		let soon = 1_500;
		for at in chained(&shared).asked.iter_mut() {
			*at = time::now() - 60_000 + soon;
		}
		// The payer's slate comes while there is no room.
		let taken = slate_comes((&mut listener, &shared), &announced, &payers, from);
		// Room comes, and the node has its turn: and then the first
		// sender's next slate comes, as one of his does every moment.
		sleep(Duration::from_millis(soon + 100));
		listener.tick(time::now());
		listener.wallet_events(&shared, &[], Vec::new());
		slate_comes((&mut listener, &shared), &announced, &junk(2), from);
		listener.tick(time::now());
		listener.wallet_events(&shared, &[], Vec::new());
		let answered = purse(&wallet).answered_slate(&[7; 16]);
		let next = purse(&wallet).answered_slate(&[2; 16]);
		let _ = fs::remove_dir_all(&dir);
		assert!(
			answered || !taken,
			"a true payment was taken (its payer is told that it was passed on, and waits) and \
			 was not answered, for the slates of one sender: whose next was answered ({}) when \
			 room came",
			next
		);
	}

	/// A wallet that is reached, in a node that listens, which answers
	/// `most` payments of no invoice in a minute, and none of them where
	/// it is not `auto`: the directory of the node's logs, its thread,
	/// the wallet, and what the wallet announced, which a payer seals to.
	fn reached_wallet(
		test: &str,
		(most, auto): (usize, bool),
	) -> (PathBuf, Listener, super::Purse, Arc<Vec<u8>>) {
		use crate::online::Online;
		let (dir, mut listener, _) = listening(test, false);
		let wallet = Arc::new(Mutex::new(Wallet::new([1; 16])));
		let mut random = super::chance;
		let online = Online::new(super::signing_key(&wallet), time::now(), &mut random);
		let mut online = online.unwrap();
		// (As a node's wallet: [`Online::defer`].)
		online.defer();
		let announced = online.bound(0).unwrap();
		{
			let mut guard = chained(listener.chain.as_ref().unwrap());
			guard.online = Some(online);
			(guard.asked_most, guard.auto_receive) = (most, auto);
		}
		listener.wallet = Some(wallet.clone());
		(dir, listener, wallet, announced)
	}

	/// How many answers the wallet of the node gave, that the node they
	/// are offered to has not said what became of: each answer that the
	/// wallet gives is one more.
	fn answers_given(shared: &Shared) -> usize {
		let guard = chained(shared);
		(guard.online.as_ref()).map_or(0, crate::online::Online::answering)
	}

	#[test]
	fn server_payment_of_no_invoice_refused_is_not_taken() {
		// A wallet answers only its invoices (--no-auto-receive), and one
		// who knows no better pays its address: the slate is of no invoice,
		// and is refused, as it is meant to be. But whoever sent it is to
		// be told so. Where the wallet takes the message all the same, the
		// node that it came by tells the payer that it was passed on: and
		// the payer waits for an answer that never comes, for as long as a
		// message is kept, at each node that the wallet is reached at, and
		// is told at last that it did not come in time. (No limit of so
		// many a minute has a part in this: nothing came before.)
		use crate::slate::Slate;
		let set = (crate::server::ASKED_A_MINUTE, false);
		let (dir, mut listener, wallet, announced) =
			reached_wallet("server_no_invoice_refused", set);
		let shared = listener.chain.clone().unwrap();
		let from = SocketAddr::from(([10, 0, 0, 66], 3737));
		let payers = Slate::begun([7; 16], (3, 1), [2; 32], b"", b"");
		let taken = slate_comes((&mut listener, &shared), &announced, &payers, from);
		let answered = purse(&wallet).answered_slate(&[7; 16]);
		let _ = fs::remove_dir_all(&dir);
		assert!(
			answered || !taken,
			"a payment of no invoice, which a wallet that answers only invoices refuses, was \
			 taken: its payer is told that it was passed on, and waits for an answer that never \
			 comes"
		);
	}

	#[test]
	fn server_payment_of_an_invoice_run_out_is_not_taken() {
		// One who was given an invoice pays it a moment too late: by the
		// wallet's clock its time is past, and the wallet does not answer
		// it, as it answers none that is of another payer, or of another
		// amount, or that it cannot keep. The limit of so many a minute let
		// it through: it is the wallet that will not. And here too the
		// message was taken before the wallet was asked: so the payer is
		// told that it was passed on, and waits out an answer that never
		// comes, where he might have been told at once.
		use crate::slate::Slate;
		let set = (crate::server::ASKED_A_MINUTE, true);
		let (dir, mut listener, wallet, announced) = reached_wallet("server_invoice_run_out", set);
		let shared = listener.chain.clone().unwrap();
		let from = SocketAddr::from(([10, 0, 0, 66], 3737));
		let past = time::now() / 1000 - 1;
		let (number, _) = purse(&wallet).invoice(5, b"", past).unwrap();
		let payers = Slate::begun(number, (5, 1), [2; 32], b"", b"");
		let taken = slate_comes((&mut listener, &shared), &announced, &payers, from);
		let answered = answers_given(&shared);
		let _ = fs::remove_dir_all(&dir);
		assert!(
			answered == 1 || !taken,
			"a payment of an invoice whose time is past, which the wallet does not answer, was \
			 taken: its payer is told that it was passed on, and waits for an answer that never \
			 comes"
		);
	}

	#[test]
	fn server_slate_answered_before_is_not_taken_again_for_nothing() {
		// A payer's slate comes and is answered: and the answer is lost on
		// its way back, as when the node that it goes by lets go of it for
		// room. The payer waits it out, and sends the slate by the next
		// node that the wallet is reached at: a new message, of the same
		// slate. The wallet may answer it again, as it does one of an
		// invoice; or, if a slate of no invoice is answered once and no
		// more, it is not to take the message either. Taken and not
		// answered, the payer is told again that it was passed on, and
		// waits as long again at that node, and at each after it: so that
		// passing on to the next node, which is there for what is lost, is
		// of no use once the wallet has answered.
		use crate::slate::Slate;
		let set = (crate::server::ASKED_A_MINUTE, true);
		let (dir, mut listener, wallet, announced) = reached_wallet("server_answered_before", set);
		let shared = listener.chain.clone().unwrap();
		let first = SocketAddr::from(([10, 0, 0, 66], 3737));
		let next = SocketAddr::from(([10, 0, 0, 67], 3737));
		let payers = Slate::begun([7; 16], (3, 1), [2; 32], b"", b"");
		slate_comes((&mut listener, &shared), &announced, &payers, first);
		assert!(
			purse(&wallet).answered_slate(&[7; 16]),
			"the wallet answered no slate at all"
		);
		let given = answers_given(&shared);
		assert_eq!(given, 1);
		// (Sealed anew, as the payer seals it for the next node: of
		// another id.)
		let taken = slate_comes((&mut listener, &shared), &announced, &payers, next);
		let again = answers_given(&shared) > given;
		let _ = fs::remove_dir_all(&dir);
		assert!(
			again || !taken,
			"a slate that the wallet answered before, sent again by its payer when no answer \
			 came, was taken and not answered: the payer is told that it was passed on, and \
			 waits for nothing"
		);
	}

	#[test]
	fn server_slates_taken_no_more_than_are_answered_while_payers_wait() {
		// More payments come to a wallet in a minute than it answers in
		// one: of many who pay a shop at once, or of one sender who would
		// have it so. A payer that is told that his slate was passed on
		// waits for its answer for as long as a message is kept
		// ([`crate::online::KEPT`]), and then gives the payment up. So the
		// wallet may put by, to answer when there is room, no more than it
		// can answer in that time, at so many a minute: and any past that
		// is not to be taken, so that its payer is told at once. A wallet
		// that puts by all that comes, and answers in the order that they
		// came, is no better than one that answers none of them: whoever
		// sends many is before every payer, and each payer is told that
		// his payment was passed on, and has given it up when its turn
		// comes.
		use crate::slate::Slate;
		let most = 1;
		let (dir, mut listener, wallet, announced) =
			reached_wallet("server_no_more_taken", (most, true));
		let shared = listener.chain.clone().unwrap();
		let from = SocketAddr::from(([10, 0, 0, 66], 3737));
		let slate = |n: u8| Slate::begun([n; 16], (5, 1), [9; 32], b"", b"");
		slate_comes((&mut listener, &shared), &announced, &slate(1), from);
		assert!(
			purse(&wallet).answered_slate(&[1; 16]),
			"the wallet answered no slate at all"
		);
		// As many more as are answered in an hour, within the minute: how
		// many of them are taken, and not answered.
		let many = 60;
		let mut waiting = 0;
		for n in 2..2 + many {
			let taken = slate_comes((&mut listener, &shared), &announced, &slate(n), from);
			if taken && !purse(&wallet).answered_slate(&[n; 16]) {
				waiting += 1;
			}
		}
		let _ = fs::remove_dir_all(&dir);
		// (Those of each minute that a payer waits, and of one more, for
		// what a minute begun leaves.)
		let in_time = most * (crate::online::KEPT / 60_000 + 1) as usize;
		assert!(
			waiting <= in_time,
			"{} payments were taken and not answered, of {} that came in a minute to a wallet \
			 that answers {} a minute: their payers are told that they were passed on, and no \
			 more than {} can be answered before a payer gives up",
			waiting,
			many,
			most,
			in_time
		);
	}

	#[test]
	fn server_invoice_asked_again_answered_despite_slates_of_no_invoice() {
		// A wallet gave an invoice, and its payer's slate came and was
		// answered: of an open invoice, whatever else came. The answer is
		// lost on its way back, and the payer asks again: the same slate,
		// of the same payer, which the wallet answers again as it was.
		// Meanwhile whoever knows the wallet's address seals slates of no
		// invoice to it, as many as are answered in a minute. Those are to
		// take nothing from the payer of the invoice: an invoice is what a
		// wallet gives so as to be paid whoever else sends what, and none
		// can ask again of it but the one payer that it was answered for.
		// Counted with the slates of no invoice, the invoice is paid only
		// if its first answer comes back: and one that has no invoice has
		// it not come back for as long as he cares to send.
		use crate::slate::Slate;
		let (dir, mut listener, wallet, announced) =
			reached_wallet("server_invoice_again_despite_none", (1, true));
		let shared = listener.chain.clone().unwrap();
		let from = SocketAddr::from(([10, 0, 0, 66], 3737));
		let until = time::now() / 1000 + 600;
		let (number, _) = purse(&wallet).invoice(5, b"", until).unwrap();
		let payers = Slate::begun(number, (5, 1), [2; 32], b"", b"");
		slate_comes((&mut listener, &shared), &announced, &payers, from);
		assert_eq!(
			answers_given(&shared),
			1,
			"the invoice was not answered at all"
		);
		// The slate of no invoice, which is answered: and no more are in
		// this minute.
		let junk = Slate::begun([1; 16], (5, 1), [9; 32], b"", b"");
		slate_comes((&mut listener, &shared), &announced, &junk, from);
		assert_eq!(answers_given(&shared), 2);
		// The payer of the invoice asks again.
		slate_comes((&mut listener, &shared), &announced, &payers, from);
		let given = answers_given(&shared);
		let _ = fs::remove_dir_all(&dir);
		assert_eq!(
			given, 3,
			"the payer of an invoice, who asked again when its answer did not come, was not \
			 answered: for a slate of no invoice, of whoever knows the wallet's address"
		);
	}

	#[test]
	fn server_invoice_asked_again_answered_despite_another_asked_again() {
		// A wallet that answers only its invoices gave one to each of two
		// payers, and answered each. The first asks again, and again, as
		// often as are answered in a minute (which is once, here): each is
		// answered as before, which is a signature, and is counted. Then
		// the second, whose answer was lost on its way, asks again: once.
		// It is to be answered. How often one invoice is asked of again is
		// that invoice's to be counted by, which is of one payer: counted
		// for all invoices together, whoever was given one invoice of a
		// shop's keeps every other payer of the shop from being answered
		// again, for as long as he cares to ask.
		use crate::slate::Slate;
		let (dir, mut listener, wallet, announced) =
			reached_wallet("server_invoice_again_despite_another", (1, false));
		let shared = listener.chain.clone().unwrap();
		let from = SocketAddr::from(([10, 0, 0, 66], 3737));
		let until = time::now() / 1000 + 600;
		let (one, _) = purse(&wallet).invoice(5, b"", until).unwrap();
		let (other, _) = purse(&wallet).invoice(5, b"", until).unwrap();
		let first = Slate::begun(one, (5, 1), [9; 32], b"", b"");
		let second = Slate::begun(other, (5, 1), [2; 32], b"", b"");
		slate_comes((&mut listener, &shared), &announced, &first, from);
		slate_comes((&mut listener, &shared), &announced, &second, from);
		assert_eq!(
			answers_given(&shared),
			2,
			"the invoices were not each answered"
		);
		// The first asks again, and is answered again: and no more are in
		// this minute.
		slate_comes((&mut listener, &shared), &announced, &first, from);
		assert_eq!(answers_given(&shared), 3);
		// The second asks again.
		slate_comes((&mut listener, &shared), &announced, &second, from);
		let given = answers_given(&shared);
		let _ = fs::remove_dir_all(&dir);
		assert_eq!(
			given, 4,
			"the payer of an invoice, who asked again when its answer did not come, was not \
			 answered: for another invoice's payer, who asked again as often as are answered \
			 in a minute"
		);
	}

	#[test]
	fn server_certificate_not_held_is_not_taken() {
		// A certificate of a name under a name comes to the wallet that it
		// names, sealed to it as a slate is: of a name that the wallet's
		// chain has not, as that of a node that is behind has not the
		// block yet that made the name. The wallet cannot hold it to the
		// key that the name stands for, and does not hold it; as it holds
		// none that it has no room for. Whoever gave it is to be told so,
		// and gives it again later. Where the message is taken before the
		// wallet is asked, the giver is told that it was passed on, takes
		// the name as given, and gives it no more until it is signed anew:
		// and what is paid to the name meanwhile finds no wallet.
		use crate::online::Out;
		use crate::relay::Notice;
		use crate::sealed;
		let set = (crate::server::ASKED_A_MINUTE, true);
		let (dir, mut listener, wallet, announced) = reached_wallet("server_cert_not_held", set);
		let shared = listener.chain.clone().unwrap();
		let from = SocketAddr::from(([10, 0, 0, 66], 3737));
		let now = time::now();
		let (label, name) = (Name::new("alice").unwrap(), Name::new("shop").unwrap());
		let holder = purse(&wallet).online_id();
		let expires = now / 1000 + crate::subname::HOLDS;
		let signer = sealed::identity(&[8; 32]);
		let cert = crate::subname::certify(&signer, (&label, &name), &holder, (1, expires));
		let to = sealed::Announced::read(&announced, now / 1000).unwrap();
		let reply = crate::mlkem::keygen(&[5; 64]);
		let chance = super::chance().unwrap();
		let kind = sealed::KIND_NAME;
		let bytes = sealed::seal(&to, reply.public_key(), kind, &cert, &chance).unwrap();
		let id = sealed::sealed_id(&bytes);
		let (outs, _, events) = {
			let mut guard = chained(&shared);
			let Chained { relay, online, .. } = &mut *guard;
			let came = (sync::Object::Sealed, id, bytes, from);
			super::came_whole((relay, online), came, &|_: &Name| None, now)
		};
		assert!(
			events.contains(&crate::online::Event::Named(cert)),
			"the certificate did not come to the wallet"
		);
		listener.wallet_events(&shared, &[], events);
		let taken = outs.contains(&Out::Notice(from, id, Notice::Taken));
		let point = crate::subname::point(&label, &name);
		let held = purse(&wallet).held_names().contains_key(&point);
		let _ = fs::remove_dir_all(&dir);
		assert!(
			held || !taken,
			"a certificate of a name that the wallet does not hold was taken: whoever gave it \
			 is told that it was passed on, and takes the name as given"
		);
	}

	#[test]
	fn server_new() {
		let config = NodeConfig {
			no_mine: true,
			..NodeConfig::default()
		};
		let server = Server::new(
			config.clone(),
			PathBuf::from("/logs"),
			PathBuf::from("/data"),
		);
		assert_eq!(server.config(), &config);
		assert_eq!(server.logs_path(), Path::new("/logs"));
		assert_eq!(server.data_path(), Path::new("/data"));
		assert!(server.main_log.is_none());
	}

	#[test]
	fn server_start() {
		let dir = fresh("server_start");
		let data = dir.join("data");
		fs::create_dir_all(&data).unwrap();

		// With no log given, the main log is `main.log` in the directory.
		let config = NodeConfig {
			main_log_max_size: 1_000_000,
			request_log_max_age: 0,
			request_log_max_size: 0,
			no_mine: true,
			threads: 3,
			// Port 0 is any port that is free.
			listener: "127.0.0.1:0".parse().unwrap(),
			..NodeConfig::default()
		};
		let mut server = Server::new(config, dir.clone(), data.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		assert!(addr.ip().is_loopback());
		assert_ne!(addr.port(), 0);
		assert!(server.main_log.is_some());
		// There are no peers from a time before.
		assert_eq!(opened.peers.known_len(), 0);
		assert!(opened.peers.is_empty());

		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines.len(), 91);
		// The chain that the store has is not told of, there being none
		// yet; nor the wallet, which is made, there being none.
		assert!(!s.contains("Chain is at height"), "{}", s);
		assert!(!s.contains("Wallet"), "{}", s);
		let wallet = data.join(crate::server::WALLET_FILE);
		assert!(wallet.is_file() && opened.wallet.is_some());
		// With the time, which is that of the line, and that it is UTC.
		let (header, told) = lines[0].split_once("] ").unwrap();
		assert_eq!(
			told.len(),
			"Server starting up at 2026-12-03 21:11:36 UTC.".len()
		);
		assert!(told.starts_with("Server starting up at 20"), "{}", told);
		assert!(told.ends_with(" UTC."), "{}", told);
		assert_eq!(told[22..38], header[1..17]);
		let id = display::hex(opened.peers.id());
		assert_eq!(id.len(), 64);
		// The first half of the id of the node is with the configuration.
		assert!(lines[2].ends_with(&format!("] node_id:                 {}", &id[..32])));
		// It is not ready until its threads are at work.
		assert!(!s.contains("Server is ready!"));

		// The spacers have no header, and are a hundred dashes.
		assert_eq!(lines[1], "-".repeat(100));
		assert_eq!(lines[90], "-".repeat(100));
		assert!(
			lines[70].ends_with("] no_password:             false"),
			"{}",
			s
		);

		// The values are in one column, set by the longest name, and the
		// strings are between quotes.
		let has = |text: String| lines.iter().any(|l| l.ends_with(&text));
		// Every option that the help message tells of is told of here,
		// by the name of its flag: but the two that only ask for
		// something to be printed, the two for finding faults, which are
		// told of only when set, and `--peer`, of which there are many.
		let help = crate::config::help();
		let flags = help.lines().filter_map(|line| line.strip_prefix("  --"));
		let flags: Vec<&str> = flags.filter_map(|f| f.split_whitespace().next()).collect();
		assert!(flags.len() > 20);
		for flag in flags {
			let name = match flag.trim_end_matches(',') {
				"help" | "version" | "debug" | "verbose-request-log" | "no-proofs" => continue,
				// (And those of a dev network, told of likewise.)
				flag if crate::dev::FLAGS.contains(&format!("--{}", flag).as_str()) => continue,
				"peer" => String::from("peers"),
				"seed" => String::from("seeds"),
				flag => flag.replace('-', "_"),
			};
			let row = format!("] {}:", name);
			assert!(
				lines.iter().any(|l| l.contains(&row)),
				"{} is not logged",
				flag
			);
		}
		assert!(has(format!(
			"] logs_path:               '{}'",
			dir.display()
		)));
		assert!(has(format!(
			"] main_log:                '{}'",
			dir.join("main.log").display()
		)));
		assert!(has(format!(
			"] stat_log:                '{}'",
			dir.join("stat.log").display()
		)));
		// (No log of requests is written unless one is asked for.)
		assert!(has(String::from("] request_log:             none")));
		assert!(!dir.join("request.log").exists());
		assert!(has(format!(
			"] data_path:               '{}'",
			data.display()
		)));
		assert!(has(String::from("] main_log_max_age:        1 hr")));
		assert!(has(String::from("] main_log_max_size:       976.56 KiB")));
		assert!(has(String::from("] request_log_max_age:     none")));
		assert!(has(String::from("] request_log_max_size:    none")));
		assert!(has(String::from("] request_log_queue:       8,192")));
		assert!(has(String::from("] stat_log_max_age:        1 hr")));
		assert!(has(String::from("] stat_log_max_size:       1 MiB")));
		assert!(has(String::from("] no_mine:                 true")));
		// The options for finding faults are told of only when set.
		assert!(!s.contains("WARNING"));
		assert!(!s.contains("] debug:"));
		assert!(!s.contains("] verbose_request_log:"));
		assert!(!s.contains("] no_proofs:"));
		assert!(has(String::from("] threads:                 3")));
		assert!(has(String::from("] peers:                   none")));
		assert!(has(String::from("] seeds:                   none")));
		assert!(has(String::from("] no_seeds:                false")));
		assert!(has(String::from("] known_peers:             0")));
		assert!(has(String::from("] peer_max_age:            24 hr")));
		assert!(has(String::from("] peer_store_interval:     1 min")));
		assert!(has(String::from("] max_live_peers:          256")));
		assert!(has(String::from("] max_stored_peers:        4,096")));
		assert!(has(String::from("] max_unconfirmed_peers:   1,024")));
		assert!(has(String::from("] max_peers_per_host:      2")));
		assert!(has(String::from("] max_peers_per_network:   8")));
		assert!(has(String::from("] max_outbound_peers:      16")));
		assert!(has(String::from("] max_tx_size:             256 KiB")));
		// After a header of 26 bytes and a name padded to 24, with a space.
		for line in &lines[2..28] {
			assert_eq!(line.as_bytes()[50], b' ');
			assert_ne!(line.as_bytes()[51], b' ');
		}

		// The store is made, and the other logs are not yet.
		assert!(data.join("store").exists());
		assert!(!dir.join("stat.log").exists());
		assert!(!dir.join("request.log").exists());

		// The node has the same id when it is started again.
		drop(opened);
		let mut config = local();
		config.peers = vec![
			"10.0.0.1:3737".parse().unwrap(),
			"10.0.0.2:1".parse().unwrap(),
		];
		let mut again = Server::new(config, dir.clone(), data.clone());
		let opened = again.open().unwrap();
		assert_eq!(display::hex(opened.peers.id()), id);
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(
			s.lines()
				.any(|l| l.ends_with("] peers:                   10.0.0.1:3737, 10.0.0.2:1"))
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_start_logs_given() {
		let dir = fresh("server_start_logs_given");
		let logs = dir.join("logs");
		fs::create_dir_all(&logs).unwrap();

		// A log that is given goes where it is given; the others, in the
		// directory.
		let mut config = local();
		config.main_log = Some(dir.join("mine.log"));
		config.request_log = Some(dir.join("elsewhere").join("request.log"));
		config.request_logs_enabled = true;
		let mut server = Server::new(config, logs.clone(), dir.clone());
		server.open().unwrap();

		let s = fs::read_to_string(dir.join("mine.log")).unwrap();
		let has = |text: String| s.lines().any(|l| l.ends_with(&text));
		assert!(has(format!(" '{}'", logs.display())));
		assert!(has(format!(" '{}'", dir.join("mine.log").display())));
		assert!(has(format!(" '{}'", logs.join("stat.log").display())));
		assert!(has(format!(
			" '{}'",
			dir.join("elsewhere").join("request.log").display()
		)));
		assert!(!logs.join("main.log").exists());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_listens() {
		let dir = fresh("server_listens");
		let mut config = local();
		let mut server = Server::new(config.clone(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();

		// What is sent to the address reaches the listener.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.send_to(b"hello", addr).unwrap();
		let mut datagram = [0u8; 16];
		let (len, from) = opened.listener.recv_from(&mut datagram).unwrap();
		assert_eq!(&datagram[..len], b"hello");
		assert_eq!(from, sender.local_addr().unwrap());

		// An address that is taken cannot be listened on again.
		config.listener = addr;
		let other = fresh("server_listens_other");
		let mut second = Server::new(config, other.clone(), other.clone());
		let r = second.open();
		// The error says why, as the system has it, and the log and
		// the standard error what it was that could not be done.
		assert!(matches!(r, Err(ref err) if matches!(err.code(), Code::Os(_))));
		assert!(second.main_log.is_none());
		let s = fs::read_to_string(other.join("main.log")).unwrap();
		let told = format!("] Cannot listen on udp {}: ", addr);
		assert_eq!(s.lines().filter(|line| line.contains(&told)).count(), 1);

		// Nor can a store that is open be opened by another node.
		let mut third = Server::new(local(), other.clone(), dir.clone());
		assert!(matches!(third.open(), Err(ref err) if err.code() == Code::StoreLocked));
		let s = fs::read_to_string(other.join("main.log")).unwrap();
		let told = format!(
			"] Cannot open the store '{}': in use",
			dir.join("store").display()
		);
		assert!(s.lines().any(|line| line.ends_with(&told)), "{}", s);
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(&other);
	}

	#[test]
	fn server_debug() {
		let dir = fresh("server_debug");
		let mut config = local();
		config.threads = 4;
		config.debug = true;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let _running = server.run(opened).unwrap();

		// Twenty datagrams, of 1 to 20 bytes, none of them a message.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = sender.local_addr().unwrap();
		for len in 1..=20 {
			sender.send_to(&vec![0u8; len], addr).unwrap();
		}

		// Each is logged once, by one of the four threads.
		let log = dir.join("main.log");
		assert!(wait(|| datagrams(&log).len() >= 20));
		let lines = datagrams(&log);
		assert_eq!(lines.len(), 20);
		let mut sizes = Vec::new();
		for line in &lines {
			// `3: 17 bytes from 127.0.0.1:40000: not a message: too short`
			let (thread, rest) = line.split_once(": ").unwrap();
			assert!(thread.parse::<usize>().unwrap() < 4);
			let (bytes, rest) = rest.split_once(" bytes from ").unwrap();
			let bytes = bytes.parse::<usize>().unwrap();
			let why = match bytes {
				1..=5 => "too short",
				_ => "not of this network",
			};
			assert_eq!(rest, format!("{}: not a message: {}", from, why));
			sizes.push(bytes);
		}
		sizes.sort();
		assert_eq!(sizes, (1..=20).collect::<Vec<_>>());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_tell_not_held_by_terminal_that_takes_nothing() {
		// A thread that listens tells whoever is at the prompt of what
		// came, and goes on to the next datagram: whether or not the
		// terminal takes what is written to it. One that is stopped
		// (Ctrl-S, a selection in a console window, a link that stalls)
		// takes nothing, and a thread that waited for it would hear no
		// more datagrams until someone let it go on.
		//
		// What is written to cannot be changed in a process that runs:
		// so the test runs itself again, as a child whose output is a
		// pipe that nobody reads, and which says how it ended by the
		// code it ends with.
		const CHILD: &str = "TABMINER_TEST_TELLS_UNREAD";
		const NAME: &str = "server::test::server_tell_not_held_by_terminal_that_takes_nothing";
		const TOLD: i32 = 7;
		const HELD: i32 = 8;
		if std::env::var_os(CHILD).is_none() {
			let mut child = std::process::Command::new(std::env::current_exe().unwrap())
				.args([NAME, "--exact"])
				.env(CHILD, "1")
				.stdin(std::process::Stdio::null())
				.stdout(std::process::Stdio::piped())
				.spawn()
				.unwrap();
			// (Were the child never to end, the test would fail and not
			// wait for ever.)
			let until = Instant::now() + PATIENCE;
			let ended = loop {
				match child.try_wait().unwrap() {
					Some(status) => break status.code(),
					None if Instant::now() > until => {
						child.kill().unwrap();
						break Some(HELD);
					}
					None => sleep(Duration::from_millis(20)),
				}
			};
			// The pipe was open to here, and nothing read from it.
			drop(child.stdout.take());
			let held = match ended {
				Some(TOLD) => false,
				Some(HELD) => true,
				other => panic!("the child did not come to tell: it ended with {:?}", other),
			};
			assert!(
				!held,
				"the thread that told was held by what it wrote to, which took nothing: \
				 a node whose terminal is stopped hears no more datagrams"
			);
			return;
		}

		// The child: a listener that tells aloud, as one does once the
		// prompt runs.
		let dir = fresh("server_tell_not_held_by_terminal_that_takes_nothing");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let (updates, _queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: None,
			debug: false,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::new(AtomicBool::new(true)),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		// More than any pipe holds, in lines such as a payment that
		// came is told of by: a few hundred thousand bytes.
		let told = "Payment 0123456789abcdef received: 1.00000000 to this wallet, \
		            unverified until a block has it";
		let (done, went_on) = mpsc::channel();
		thread::spawn(move || {
			for _ in 0..4096 {
				listener.tell(told);
			}
			let _ = done.send(());
		});
		// A thread that is not held has told them all in much less.
		let ended = match went_on.recv_timeout(Duration::from_secs(5)) {
			Ok(()) => TOLD,
			Err(_) => HELD,
		};
		let _ = fs::remove_dir_all(&dir);
		std::process::exit(ended);
	}

	/// How a child that a test runs itself again as ends, where its
	/// thread went on, and where it was held.
	const WENT_ON: i32 = 7;
	const WAS_HELD: i32 = 8;

	/// Runs the test `name` again as a child, which knows itself by
	/// `mark` in its environment, and whose standard output (or standard
	/// error, where `error`) is a pipe that nobody reads: which stands
	/// for a terminal that is stopped, both taking nothing of what is
	/// written. Whether the child found its thread held
	/// ([`child_ends`]).
	fn held_where_nothing_is_read(name: &str, mark: &str, error: bool) -> bool {
		use std::process::{Command, Stdio};
		let pipe = |unread: bool| match unread {
			true => Stdio::piped(),
			false => Stdio::null(),
		};
		// (What the child writes to the standard error is written to
		// it, and not kept back as what a test writes is.)
		let mut child = Command::new(std::env::current_exe().unwrap())
			.args([name, "--exact", "--nocapture"])
			.env(mark, "1")
			.stdin(Stdio::null())
			.stdout(pipe(!error))
			.stderr(pipe(error))
			.spawn()
			.unwrap();
		// (Were the child never to end, the test would fail and not
		// wait for ever.)
		let until = Instant::now() + PATIENCE;
		let ended = loop {
			match child.try_wait().unwrap() {
				Some(status) => break status.code(),
				None if Instant::now() > until => {
					child.kill().unwrap();
					break Some(WAS_HELD);
				}
				None => sleep(Duration::from_millis(20)),
			}
		};
		// The pipe was open to here, and nothing read from it.
		drop((child.stdout.take(), child.stderr.take()));
		match ended {
			Some(WENT_ON) => false,
			Some(WAS_HELD) => true,
			other => panic!("the child did not come to tell: it ended with {:?}", other),
		}
	}

	/// The end of such a child: by whether its thread says that it is
	/// done, on `went_on`, in the five seconds that one that is not held
	/// has much more than enough of.
	fn child_ends(went_on: mpsc::Receiver<()>, dir: &Path) -> ! {
		let ended = match went_on.recv_timeout(Duration::from_secs(5)) {
			Ok(()) => WENT_ON,
			Err(mpsc::RecvTimeoutError::Timeout) => WAS_HELD,
			// (A thread that died was not held: the test is at fault.)
			Err(mpsc::RecvTimeoutError::Disconnected) => 1,
		};
		let _ = fs::remove_dir_all(dir);
		std::process::exit(ended);
	}

	#[test]
	fn server_tell_not_held_while_a_line_is_typed() {
		// At a terminal whose lines are edited here, which is every
		// terminal of Linux and macOS, a line is being typed for as
		// long as the prompt waits: and what is told is written above
		// it, and the line drawn again, which is another way through
		// the terminal than that of a line told while none is typed.
		// It is the way that a node at its prompt tells by, nearly
		// always: and a thread that tells by it is no more to be held
		// by a terminal that takes nothing than one that tells by the
		// other.
		const CHILD: &str = "TABMINER_TEST_TELLS_ABOVE_UNREAD";
		const NAME: &str = "server::test::server_tell_not_held_while_a_line_is_typed";
		if std::env::var_os(CHILD).is_none() {
			assert!(
				!held_where_nothing_is_read(NAME, CHILD, false),
				"the thread that told above the line being typed was held by what it \
				 wrote to, which took nothing: a node whose terminal is stopped while \
				 its prompt waits hears no more datagrams"
			);
			return;
		}

		// The child: a listener that tells aloud, and a line that is
		// being typed at the prompt.
		let dir = fresh("server_tell_not_held_while_a_line_is_typed");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let (updates, _queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: None,
			debug: false,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::new(AtomicBool::new(true)),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		crate::terminal::test::typing(console::PROMPT);
		// More than any pipe holds, in lines such as a payment that
		// came is told of by.
		let told = "Payment 0123456789abcdef received: 1.00000000 to this wallet, \
		            unverified until a block has it";
		let (done, went_on) = mpsc::channel();
		thread::spawn(move || {
			for _ in 0..4096 {
				listener.tell(told);
			}
			let _ = done.send(());
		});
		child_ends(went_on, &dir);
	}

	#[test]
	fn server_tell_not_held_behind_prompt_that_draws() {
		// The prompt draws the line again for each key that is struck,
		// on its own thread, and holds the line for as long as it
		// draws. At a terminal that takes nothing it draws for ever:
		// which is the prompt's affair, and that of whoever types at
		// it. But a thread that listens, and has one line to tell,
		// waits then for the line that the prompt holds, though it has
		// not written a byte itself: so that a thread which wrote
		// nothing to the terminal, and took the line still to see what
		// is to be drawn, would be held as it is now.
		const CHILD: &str = "TABMINER_TEST_TELLS_BEHIND_PROMPT";
		const NAME: &str = "server::test::server_tell_not_held_behind_prompt_that_draws";
		if std::env::var_os(CHILD).is_none() {
			assert!(
				!held_where_nothing_is_read(NAME, CHILD, false),
				"the thread that had one line to tell was held behind the prompt, \
				 which drew its line at a terminal that took nothing: a key struck at \
				 a stopped terminal, and the node hears no more datagrams"
			);
			return;
		}

		// The child: a listener that tells aloud, and a prompt at which
		// keys were struck, more than any pipe holds the drawing of.
		let dir = fresh("server_tell_not_held_behind_prompt_that_draws");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let (updates, _queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: None,
			debug: false,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::new(AtomicBool::new(true)),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		crate::terminal::test::typing_on(console::PROMPT, 4096);
		// (Long enough for the prompt to have drawn as much as is
		// taken, and to be held: it is not what the test goes by, which
		// is whether the one line is ever told.)
		sleep(Duration::from_secs(1));
		let told = "Payment 0123456789abcdef received: 1.00000000 to this wallet, \
		            unverified until a block has it";
		let (done, went_on) = mpsc::channel();
		thread::spawn(move || {
			listener.tell(told);
			let _ = done.send(());
		});
		child_ends(went_on, &dir);
	}

	#[test]
	fn server_debug_not_held_by_standard_error_that_takes_nothing() {
		// With --debug a line is written for each datagram, to the
		// main log and to the standard error: by the thread that took
		// the datagram, and with the main log held, which every thread
		// of the node writes to. The standard error is not what the
		// prompt tells by, and may be a terminal where the node has no
		// prompt at all, or a pipe to what reads it a page at a time.
		// One that takes nothing is not to hold the threads that
		// listen: and here nothing of a wallet is needed, nor its
		// address known, for any datagram at all, from anyone, is a
		// line.
		const CHILD: &str = "TABMINER_TEST_DEBUG_UNREAD";
		const NAME: &str =
			"server::test::server_debug_not_held_by_standard_error_that_takes_nothing";
		if std::env::var_os(CHILD).is_none() {
			assert!(
				!held_where_nothing_is_read(NAME, CHILD, true),
				"the thread that listened was held by the standard error, which took \
				 nothing of the lines of --debug: a stranger's datagrams stop the node, \
				 and each thread that writes to the main log waits behind it"
			);
			return;
		}

		// The child: a listener with `debug`, that nobody is told
		// aloud by, and a stranger that sends it what is no message.
		let dir = fresh("server_debug_not_held_by_standard_error_that_takes_nothing");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		// Were a datagram lost, the thread would end and not wait for ever.
		opened.listener.set_read_timeout(Some(PATIENCE)).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let (updates, _queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: None,
			debug: true,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::default(),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		// More than any pipe holds, in the lines that are written of
		// them: a few hundred thousand bytes.
		let (done, went_on) = mpsc::channel();
		thread::spawn(move || {
			let mut datagram = [0u8; 100];
			for _ in 0..4096 {
				sender.send_to(b"hello", addr).unwrap();
				listener.receive_one(&mut datagram).unwrap();
			}
			let _ = done.send(());
		});
		child_ends(went_on, &dir);
	}

	#[test]
	fn server_no_debug() {
		let dir = fresh("server_no_debug");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		// Were a datagram lost, the test would fail and not wait for ever.
		let timeout = Some(PATIENCE);
		opened.listener.set_read_timeout(timeout).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = sender.local_addr().unwrap();
		let log = dir.join("main.log");
		let mut datagram = [0u8; 100];

		// No thread listens: the datagrams are taken here, one at a time,
		// so that each is known to be taken when the log is looked at.
		// Without `debug`, nothing is logged for them.
		let (updates, _queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("thread 7"),
			thread: 7,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: None,
			debug: false,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::default(),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		for _ in 0..5 {
			sender.send_to(b"hello", addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
			assert_eq!(&datagram[..5], b"hello");
			sender.send_to(&hello.encode(), addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
		}
		assert!(datagrams(&log).is_empty());

		// With it, there is a line for each, and for each that is sent
		// in answer.
		listener.debug = true;
		for _ in 0..5 {
			sender.send_to(b"hello", addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
			sender.send_to(&hello.encode(), addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
		}
		let lines = [
			format!("7: 5 bytes from {}: not a message: too short", from),
			format!("7: HELLO from {}", from),
			format!("7: HELLO_ACK to {}", from),
		];
		assert_eq!(datagrams(&log), [&lines[..]; 5].concat());

		// Each HELLO was answered, whether it was logged or not, with the
		// cookie it came with.
		sender.set_read_timeout(timeout).unwrap();
		for _ in 0..10 {
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			let ack = Message::decode(&datagram[..len]).unwrap();
			assert!(matches!(ack, Message::HelloAck { echo, .. } if echo == [8; 16]));
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_peers() {
		// Three nodes. The second is told of the first, and the third of
		// the second: each comes to know the other two.
		let dir = fresh("server_peers");
		let (_a, a, a_addr) = node(&dir.join("a"), &[]);
		let (_b, b, b_addr) = node(&dir.join("b"), &[a_addr]);
		assert!(wait(|| a.peers.len() == 1 && b.peers.len() == 1));
		assert_eq!(a.peers.peers()[0].0, b_addr);
		assert_eq!(a.peers.peers()[0].1.id, *b.peers.id());
		assert_eq!(b.peers.peers()[0].0, a_addr);
		assert_eq!(b.peers.peers()[0].1.id, *a.peers.id());

		let (_c, c, c_addr) = node(&dir.join("c"), &[b_addr]);
		assert!(wait(|| a.peers.len() == 2
			&& b.peers.len() == 2
			&& c.peers.len() == 2));
		let known = |running: &Running| {
			let mut known: Vec<SocketAddr> = running
				.peers
				.peers()
				.into_iter()
				.map(|(addr, _)| addr)
				.collect();
			known.sort();
			known
		};
		let sorted = |mut addrs: Vec<SocketAddr>| {
			addrs.sort();
			addrs
		};
		assert_eq!(known(&a), sorted(vec![b_addr, c_addr]));
		assert_eq!(known(&b), sorted(vec![a_addr, c_addr]));
		assert_eq!(known(&c), sorted(vec![a_addr, b_addr]));

		// Each new peer is told of in the main log, debug or not.
		let line = format!(
			"] Peer {} connected: node {}",
			a_addr,
			display::hex(&a.peers.id()[..8])
		);
		let has = |name: &str| {
			let s = fs::read_to_string(dir.join(name).join("main.log")).unwrap();
			s.lines().any(|l| l.ends_with(&line))
		};
		assert!(wait(|| has("b") && has("c")));
		assert!(!has("a"));
		// No thread has stopped.
		assert!(a.stopped.try_recv().is_err());
		assert!(b.stopped.try_recv().is_err());
		assert!(c.stopped.try_recv().is_err());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_greets_known() {
		// A node makes itself known to the peers that its store has from
		// the last time it ran, with nothing said of them when it starts.
		let dir = fresh("server_greets_known");
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		peer.set_read_timeout(Some(PATIENCE)).unwrap();
		let peer_addr = peer.local_addr().unwrap();
		let mut store = Store::open(&dir.join("store")).unwrap();
		let mut txn = store.begin();
		let known = Peer {
			id: [5; 32],
			last_seen: 1,
			sought: false,
		};
		peers::save(&mut txn, &peer_addr, &known).unwrap();
		txn.commit().unwrap();
		drop(store);

		// No thread of the server runs: what its threads do is done here,
		// a step at a time, so that nothing is waited for.
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		assert_eq!(opened.peers.known_len(), 1);
		// It is not a peer until it answers.
		assert!(opened.peers.is_empty());
		let (mut listener, queue) = by_hand(&mut server, opened);
		let addr = listener.socket.local_addr().unwrap();
		let mut datagram = [0u8; 100];

		// The first tick tries it.
		let now = crate::time::now();
		listener.tick(now);
		let (len, from) = peer.recv_from(&mut datagram).unwrap();
		assert_eq!(from, addr);
		let Message::Hello { id, cookie } = Message::decode(&datagram[..len]).unwrap() else {
			panic!("not a HELLO");
		};
		assert_eq!(id, *listener.peers.id());
		// And it is not tried again in the same second.
		listener.tick(now + 500);

		// It answers, and is a peer; and is put in the store anew.
		let ack = Message::HelloAck {
			id: [5; 32],
			echo: cookie,
			cookie: [0; 16],
		};
		peer.send_to(&ack.encode(), addr).unwrap();
		listener.receive_one(&mut [0u8; 100]).unwrap();
		let (len, _) = peer.recv_from(&mut datagram).unwrap();
		let get = Message::decode(&datagram[..len]).unwrap();
		assert!(matches!(get, Message::GetPeers { echo, .. } if echo == [0; 16]));
		assert_eq!(listener.peers.len(), 1);
		assert_eq!(listener.peers.peers()[0].0, peer_addr);
		assert_eq!(listener.peers.peers()[0].1.id, [5; 32]);
		assert!(matches!(&queue.now()[..], [Update::Peer(addr, _)] if *addr == peer_addr));
		assert_eq!(queue.now(), []);
		let _ = fs::remove_dir_all(&dir);
	}

	/// What the threads of `server` do, to be done by a test a step at a
	/// time, with no thread of the server running: a listener on the
	/// socket of `opened`, and what it hands to be put in the store.
	fn by_hand(server: &mut Server, opened: super::Opened) -> (Listener, super::Queue) {
		// Were a datagram lost, the test would fail and not wait for ever.
		let timeout = Some(PATIENCE);
		opened.listener.set_read_timeout(timeout).unwrap();
		let (updates, queue) = updates(100);
		let (requests, _) = request::channel(100);
		let listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: None,
			debug: false,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::default(),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		(listener, queue)
	}

	#[test]
	fn server_writes() {
		// What the threads that listen send to the thread that writes is
		// in the store when it is opened again.
		let dir = fresh("server_writes");
		let path = dir.join("store");
		let store = Store::open(&path).unwrap();
		// With room for every address that is sent of: the thread that
		// writes may not have taken any of them when the last is sent.
		let (updates, queue) = updates(1000);
		let kept = state_in(&dir, [0; 32]);
		let writer = thread::spawn(move || {
			write((store, kept), queue, (Duration::ZERO, 0), |told| {
				panic!("{}", told)
			})
		});
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		for n in 0..100u16 {
			let peer = Peer {
				id: [n as u8; 32],
				last_seen: n as u64,
				sought: false,
			};
			updates.send(Update::Peer(addr(n), peer));
		}
		// The last that is sent of a peer is what is kept of it.
		let seen = Peer {
			id: [7; 32],
			last_seen: 1000,
			sought: false,
		};
		updates.send(Update::Peer(addr(7), seen.clone()));
		// One that is forgotten is taken out; and it is no matter if it
		// was never there.
		updates.send(Update::Forget(addr(50)));
		updates.send(Update::Forget(addr(500)));
		// And the anchors are those that were last sent.
		updates.send(Update::Anchors(vec![addr(1)]));
		updates.send(Update::Anchors(vec![addr(2), addr(3)]));
		// With no thread left to send, it is done.
		drop(updates);
		writer.join().unwrap().unwrap();

		let store = Store::open(&path).unwrap();
		let stored = peers::load(&store).unwrap();
		assert_eq!(stored.len(), 99);
		assert_eq!(stored[7], (addr(7), seen));
		assert!(stored.iter().all(|(stored, _)| *stored != addr(50)));
		assert_eq!(stored[98].1.last_seen, 99);
		assert_eq!(peers::load_anchors(&store).unwrap(), [addr(2), addr(3)]);
		// The peers and the anchors, and the id of no node: this store
		// was never a server's.
		assert_eq!(store.verify().unwrap().keys, 100);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_writes_unpinned() {
		// Whoever has the chain reads the store as a commit left it, and
		// the store keeps all that later commits give up for as long as
		// it does. So it is told of the store whenever that is written,
		// though nothing of the chain was: or a node to which no block
		// comes, and whose peers are written time after time, would have
		// its store grow with each writing, and each take longer.
		let dir = fresh("server_writes_unpinned");
		let path = dir.join("store");
		let store = Store::open(&path).unwrap();
		let (updates, queue) = updates(1000);
		let kept = state_in(&dir, [0; 32]);
		// As a node that begins does: the chain is set over the store as
		// it is.
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let (stored, _, _) = updates.stored().unwrap();
		let mut read_by = Some(stored);
		let writer = thread::spawn(move || {
			write((store, kept), queue, (Duration::ZERO, 0), |told| {
				panic!("{}", told)
			})
		});
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		let mut sizes = Vec::new();
		for n in 0..400u16 {
			let peer = Peer {
				id: [n as u8; 32],
				last_seen: u64::from(n),
				sought: false,
			};
			updates.send(Update::Peer(addr(n % 5), peer));
			// It is told of the store as that left it, and of nothing of
			// the state: and reads the store by that from then on.
			let restored = std::cell::RefCell::new(None);
			assert!(wait(|| {
				let mut restored = restored.borrow_mut();
				*restored = restored.take().or_else(|| updates.restored());
				restored.is_some()
			}));
			assert!(updates.stored().is_none());
			read_by = restored.into_inner();
			sizes.push(fs::metadata(&path).unwrap().len());
		}
		drop(read_by);
		drop(updates);
		writer.join().unwrap().unwrap();
		// The store is no larger for the last three hundred writings
		// than it was after the first hundred.
		assert_eq!(sizes[399], sizes[99], "{:?}", &sizes[..8]);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_updates() {
		// What waits to be put in the store is the last thing asked for
		// each address, however many times it is asked: so no more wait
		// than there are addresses, and of those no more than are let.
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		let peer = |seen: u64| Peer {
			id: [1; 32],
			last_seen: seen,
			sought: false,
		};
		let (updates, queue) = updates(3);
		for seen in 0..1000 {
			updates.send(Update::Peer(addr(1), peer(seen)));
		}
		updates.send(Update::Peer(addr(2), peer(5)));
		updates.send(Update::Forget(addr(2)));
		updates.send(Update::Forget(addr(3)));
		updates.send(Update::Peer(addr(3), peer(7)));
		// With three that wait there is room for no other address, but
		// there is for those three.
		updates.send(Update::Peer(addr(4), peer(8)));
		updates.send(Update::Forget(addr(5)));
		updates.send(Update::Peer(addr(1), peer(1000)));
		let (waiting, dropped) = queue.take(Instant::now()).unwrap();
		assert_eq!(
			waiting,
			[
				Update::Peer(addr(1), peer(1000)),
				Update::Forget(addr(2)),
				Update::Peer(addr(3), peer(7))
			]
		);
		assert_eq!(dropped, 2);
		assert_eq!(
			store_full_line(1234),
			"Store queue was full: 1,234 peer updates not stored"
		);
		// When they are taken there is room again, and nothing is told
		// of twice.
		updates.send(Update::Peer(addr(4), peer(8)));
		assert_eq!(
			queue.take(Instant::now()).unwrap(),
			(vec![Update::Peer(addr(4), peer(8))], 0)
		);
		assert_eq!(queue.now(), []);

		// The thread that writes waits for what is sent, from any of
		// those that send, and for as long as there is one of them.
		let other = updates.clone();
		let taker = thread::spawn(move || {
			let mut taken = Vec::new();
			while let Some((waiting, _)) = queue.take(Instant::now()) {
				taken.extend(waiting);
			}
			taken
		});
		other.send(Update::Forget(addr(9)));
		drop(updates);
		drop(other);
		assert_eq!(taker.join().unwrap(), [Update::Forget(addr(9))]);
	}

	#[test]
	fn server_writes_every() {
		// What is to be put in the store is, at once, the first time;
		// and then not again until the time that is set has gone by,
		// what is sent meanwhile being written together. When there is
		// no longer anything that sends, what waits is written at once.
		let dir = fresh("server_writes_every");
		let path = dir.join("store");
		let store = Store::open(&path).unwrap();
		let (updates, queue) = updates(100);
		let every = Duration::from_secs(600);
		let kept = state_in(&dir, [0; 32]);
		let writer = thread::spawn(move || {
			write((store, kept), queue, (every, 0), |told| panic!("{}", told))
		});
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		let peer = |n: u16| Peer {
			id: [n as u8; 32],
			last_seen: n as u64,
			sought: false,
		};
		let pending = Arc::clone(&updates.0);
		let waits = || pending.waiting().by_addr.len();
		updates.send(Update::Peer(addr(1), peer(1)));
		assert!(wait(|| waits() == 0));
		// The rest wait: ten minutes have not gone by.
		for n in 2..=5 {
			updates.send(Update::Peer(addr(n), peer(n)));
		}
		sleep(Duration::from_millis(50));
		assert_eq!(waits(), 4);
		let started = Instant::now();
		drop(updates);
		writer.join().unwrap().unwrap();
		assert!(started.elapsed() < Duration::from_secs(60));
		// (What was told of the store as it was written reads it still,
		// until it is let go.)
		drop(pending);
		let store = Store::open(&path).unwrap();
		assert_eq!(peers::load(&store).unwrap().len(), 5);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_writes_full() {
		// That there was no room is told of by the thread that writes,
		// and what there was room for is written.
		let dir = fresh("server_writes_full");
		fs::create_dir_all(&dir).unwrap();
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(2);
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		for n in 0..10u16 {
			let peer = Peer {
				id: [n as u8; 32],
				last_seen: n as u64,
				sought: false,
			};
			updates.send(Update::Peer(addr(n), peer));
		}
		drop(updates);
		let mut told = Vec::new();
		let kept = state_in(&dir, [0; 32]);
		write((store, kept), queue, (Duration::ZERO, 0), |line| {
			told.push(line)
		})
		.unwrap();
		assert_eq!(told, ["Store queue was full: 8 peer updates not stored"]);
		let store = Store::open(&dir.join("store")).unwrap();
		let stored = peers::load(&store).unwrap();
		assert_eq!(stored.len(), 2);
		assert_eq!((stored[0].0, stored[1].0), (addr(0), addr(1)));
		let _ = fs::remove_dir_all(&dir);
	}

	/// The lines of the request log in `dir`, each without its header.
	fn requests(dir: &Path) -> Vec<String> {
		let s = fs::read_to_string(dir.join("request.log")).unwrap_or_default();
		s.lines()
			.filter_map(|line| line.split_once("] "))
			.map(|(_, rest)| String::from(rest))
			.collect()
	}

	#[test]
	fn server_thread_stops() {
		// A thread that stops, however it does, is known of where the
		// node waits for one to: with what it ended with, or, if it came
		// to a stop at what should never be, with that it is a fault.
		let dir = fresh("server_thread_stops");
		fs::create_dir_all(&dir).unwrap();
		let log = || {
			MainLog::new(Config {
				path: dir.join("main.log"),
				max_age: 0,
				max_size: 0,
				sync: true,
			})
		};
		let (stopped, results) = mpsc::channel();
		let wait = || results.recv_timeout(PATIENCE).unwrap();
		start("ends", &stopped, log(), || Ok(())).unwrap();
		assert!(wait().is_ok());
		start("fails", &stopped, log(), || Err(Code::StoreCorrupt.into())).unwrap();
		assert_eq!(wait().unwrap_err().code(), Code::StoreCorrupt);
		// Neither of those is told of here: what failed tells of itself.
		assert_eq!(
			fs::read_to_string(dir.join("main.log")).unwrap_or_default(),
			""
		);

		start("faulty", &stopped, log(), || panic!("as a test of it")).unwrap();
		assert_eq!(wait().unwrap_err().code(), Code::Fault);
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(
			s.ends_with("] The thread 'faulty' stopped: a fault in the program\n"),
			"{}",
			s
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_warnings() {
		// Each option for finding faults that is set is told of at the
		// end of the configuration, and in the place of a setting.
		let dir = fresh("server_warnings");
		fs::create_dir_all(&dir).unwrap();
		let warning = |flag: &str| {
			format!(
				"WARNING: {} set. Must not be set in a production environment.",
				flag
			)
		};
		let mut config = local();
		config.no_proofs = false;
		let server = Server::new(config.clone(), dir.clone(), dir.clone());
		assert_eq!(server.warnings(), Vec::<String>::new());
		config.debug = true;
		let server = Server::new(config.clone(), dir.clone(), dir.clone());
		assert_eq!(server.warnings(), [warning("--debug")]);
		(config.request_logs_enabled, config.verbose_request_log) = (true, true);
		let server = Server::new(config.clone(), dir.clone(), dir.clone());
		let both = [warning("--debug"), warning("--verbose-request-log")];
		assert_eq!(server.warnings(), both);
		config.no_proofs = true;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let all = [both[0].clone(), both[1].clone(), warning("--no-proofs")];
		assert_eq!(server.warnings(), all);

		let _opened = server.open().unwrap();
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		// After the last of the settings, and before the line of dashes.
		assert!(lines[43].contains("] no_mine: "), "{}", s);
		let table = dir.join("pow.table");
		let table = format!("] pow_table:               '{}'", table.display());
		assert!(lines[44].ends_with(&table), "{}", s);
		// (The network is no setting: what it began from is the
		// network's, and is not told of here.)
		assert!(
			!s.contains("] began:") && !s.contains("work_zeros"),
			"{}",
			s
		);
		assert!(
			lines[45].ends_with("] sync_point:              144"),
			"{}",
			s
		);
		assert!(
			lines[46].ends_with("] sync_behind:             288"),
			"{}",
			s
		);
		assert!(
			lines[47].ends_with("] max_undo_blocks:         1,008"),
			"{}",
			s
		);
		assert!(
			lines[48].ends_with("] keep_blocks:             1,040"),
			"{}",
			s
		);
		assert!(lines[49].ends_with("] max_block_leaves:        4"), "{}", s);
		assert!(
			lines[50].ends_with("] max_tx_size:             256 KiB"),
			"{}",
			s
		);
		assert!(
			lines[66].ends_with("] no_prompt:               false"),
			"{}",
			s
		);
		assert!(
			lines[67].ends_with("] no_wallet:               true"),
			"{}",
			s
		);
		// As they are, with no time before them, and with no colour.
		assert_eq!(lines[90..93], all);
		assert!(!s.contains('\x1b'));

		// On the standard error the first word is red, unless colour
		// is not wanted or it is not a terminal.
		assert_eq!(
			painted(&both[0], true),
			"\x1b[31mWARNING\x1b[0m: --debug set. Must not be set in a production environment."
		);
		assert_eq!(painted(&both[0], false), both[0]);
		assert_eq!(
			painted(&all[2], true),
			"\x1b[31mWARNING\x1b[0m: --no-proofs set. Must not be set in a production environment."
		);
		assert_eq!(painted("other", true), "other");
		assert!(coloured(None, true));
		assert!(coloured(Some("".into()), true));
		assert!(!coloured(Some("1".into()), true));
		assert!(!coloured(None, false));
		assert!(!coloured(Some("1".into()), false));
		assert_eq!(lines[93], "-".repeat(100));
		assert!(!s.contains("] debug:") && !s.contains("] no_proofs:"));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_verbose_request_log() {
		// Where it is asked for, each line of the request log ends with
		// the bytes of the datagram, whether it is a message or not.
		let dir = fresh("server_verbose_request_log");
		fs::create_dir_all(&dir).unwrap();
		let mut config = local();
		(config.request_logs_enabled, config.verbose_request_log) = (true, true);
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (_stopped, _peers) = server.run(opened).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();

		sender.send_to(b"hello", addr).unwrap();
		assert!(wait(|| requests(&dir).len() == 1));
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		sender.send_to(&hello.encode(), addr).unwrap();
		assert!(wait(|| requests(&dir).len() == 2));
		let lines = requests(&dir);
		assert!(lines[0].ends_with(" data=68656c6c6f"), "{}", lines[0]);
		let data = format!(" data={}", display::hex(&hello.encode()));
		assert!(lines[1].ends_with(&data), "{}", lines[1]);
		assert!(
			lines[1].contains(" HELLO 70 -> HELLO_ACK 70 "),
			"{}",
			lines[1]
		);

		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let warning =
			"\nWARNING: --verbose-request-log set. Must not be set in a production environment.\n";
		assert!(s.contains(warning), "{}", s);
		assert!(!s.contains("--debug set"), "{}", s);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_request_log() {
		// A datagram that the node has reason to hear is a line of the
		// request log, with no `debug`: and one that it has none to is
		// counted there.
		//
		// (Of a node that listens on one thread: so that each datagram
		// is done with, and counted, before the next is taken. Of two,
		// one that was not heard may be counted after a request that
		// was sent later is logged, and be told of in another line.)
		let dir = fresh("server_request_log");
		let (_server, running, addr) = node_with(&dir, &[], |config| config.threads = 1);
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.set_read_timeout(Some(PATIENCE)).unwrap();
		let from = sender.local_addr().unwrap();
		let mut datagram = [0u8; 100];

		// What is no message, and a HELLO from an address that the node
		// knows nothing of, are not heard: anyone may send as many as
		// it likes, and neither is a line.
		sender.send_to(b"hello", addr).unwrap();
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		sender.send_to(&hello.encode(), addr).unwrap();
		let (len, _) = sender.recv_from(&mut datagram).unwrap();
		let Message::HelloAck { cookie, .. } = Message::decode(&datagram[..len]).unwrap() else {
			panic!("not a HELLO_ACK");
		};
		assert!(requests(&dir).is_empty());
		let get = Message::GetPeers {
			id: [9; 32],
			echo: cookie,
			cookie: [0; 16],
		};
		// One at a time: the lines are in the order that the requests
		// were done with. When one is logged,
		// there is a line for those that were not heard, if it is the
		// first for a while.
		let unheard = |line: &String| line.ends_with(" not heard, and not logged");
		let heard = || -> Vec<String> {
			let lines = requests(&dir).into_iter();
			lines.filter(|line| !unheard(line)).collect()
		};
		sender.send_to(&get.encode(), addr).unwrap();
		assert!(wait(|| heard().len() == 1));
		sender.send_to(&get.encode(), addr).unwrap();
		assert!(wait(|| heard().len() == 2));
		assert_eq!(running.peers.len(), 1);
		// And a HELLO from a peer is heard.
		sender.send_to(&hello.encode(), addr).unwrap();
		assert!(wait(|| heard().len() == 3));
		let lines = heard();
		let counted: Vec<String> = requests(&dir).into_iter().filter(unheard).collect();
		assert_eq!(counted, ["2 datagrams not heard, and not logged"]);

		// `127.0.0.1:40000 HELLO 70 -> HELLO_ACK 70 12us thread=0`, but
		// for the time it took and the thread that took it.
		let lines: Vec<String> = lines
			.iter()
			.map(|line| {
				let (before, after) = line.split_once("us thread=").unwrap();
				let (before, micros) = before.rsplit_once(' ').unwrap();
				assert!(micros.replace(',', "").parse::<u64>().is_ok(), "{}", line);
				let (thread, after) = after.split_at(1);
				assert_eq!(thread, "0", "{}", line);
				format!("{}{}", before, after)
			})
			.collect();
		assert_eq!(
			lines,
			[
				format!("{} GET_PEERS 70 -> PEERS 23 peer=new", from),
				format!("{} GET_PEERS 70 -> PEERS 23 peer=seen", from),
				format!("{} HELLO 70 -> HELLO_ACK 70", from),
			]
		);
		// None of it is in the main log.
		assert!(datagrams(&dir.join("main.log")).is_empty());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_main_log_fails() {
		// A main log that cannot be written does not stop the node, nor
		// keep it from starting.
		let dir = fresh("server_main_log_fails");
		let logs = dir.join("missing");
		let config = Config {
			path: logs.join("main.log"),
			max_age: 0,
			max_size: 0,
			sync: true,
		};
		let mut log = MainLog::new(config);
		let mut shared = log.share().unwrap();
		assert!(!log.failing.load(Ordering::Relaxed));
		log.log("lost");
		log.log_all_no_header("lost");
		// That it could not be written is known to all that share it.
		assert!(shared.failing.load(Ordering::Relaxed));
		shared.log("lost");
		assert!(!logs.exists());
		// Once it can be, it is.
		fs::create_dir_all(&logs).unwrap();
		shared.log("kept");
		assert!(!log.failing.load(Ordering::Relaxed));
		log.log_all_no_header("and this");
		let s = fs::read_to_string(logs.join("main.log")).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines.len(), 2);
		assert!(lines[0].ends_with("] kept"));
		assert_eq!(lines[1], "and this");

		// A server whose main log has no directory to be in starts, and
		// answers.
		let mut config = local();
		config.main_log = Some(dir.join("nowhere").join("main.log"));
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, _peers) = server.run(opened).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.set_read_timeout(Some(PATIENCE)).unwrap();
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		let mut datagram = [0u8; 100];
		for _ in 0..3 {
			sender.send_to(&hello.encode(), addr).unwrap();
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			assert_eq!(
				Message::decode(&datagram[..len]).unwrap().name(),
				"HELLO_ACK"
			);
		}
		assert!(stopped.try_recv().is_err());
		assert!(!dir.join("nowhere").exists());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_request_log_fails() {
		// A request log that cannot be written does not stop the node:
		// it is told of in the main log, once, and requests are answered.
		let dir = fresh("server_request_log_fails");
		let mut config = local();
		config.request_log = Some(dir.join("nowhere").join("request.log"));
		config.request_logs_enabled = true;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, _peers) = server.run(opened).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.set_read_timeout(Some(PATIENCE)).unwrap();
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		let mut datagram = [0u8; 100];
		let mut cookie = [0; 16];
		for _ in 0..5 {
			sender.send_to(&hello.encode(), addr).unwrap();
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			let Message::HelloAck { cookie: given, .. } =
				Message::decode(&datagram[..len]).unwrap()
			else {
				panic!("not a HELLO_ACK");
			};
			cookie = given;
		}
		// What is logged is what comes from a peer.
		let get = Message::GetPeers {
			id: [9; 32],
			echo: cookie,
			cookie: [0; 16],
		};
		let told = |text: &str| {
			let s = fs::read_to_string(dir.join("main.log")).unwrap();
			s.lines().filter(|line| line.contains(text)).count()
		};
		assert!(wait(|| told("] Request log cannot be written: ") == 1));
		// The node said that it was ready when its threads were at work,
		// once, and after all that it wrote as it opened.
		assert_eq!(told("] Server is ready!"), 1);

		// When it can be written, that is told of too.
		fs::create_dir_all(dir.join("nowhere")).unwrap();
		// A log that could not be written is tried no more than once a
		// second, so requests are sent until one is logged. How many
		// were not logged is as it happened to be: the thread that
		// writes the log is not waited for.
		assert!(wait(|| {
			sender.send_to(&get.encode(), addr).unwrap();
			told("] Request log is written again") == 1
		}));
		assert_eq!(told("] Request log cannot be written: "), 1);
		assert!(stopped.try_recv().is_err());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_stat_log() {
		// A node that runs has a log of statistics, which begins with
		// the names of the columns and a line for what there is so far.
		let dir = fresh("server_stat_log");
		let (_server, _running, _addr) = node(&dir, &["127.0.0.1:9".parse().unwrap()]);
		let log = dir.join("stat.log");
		let lines = || -> Vec<String> {
			let s = fs::read_to_string(&log).unwrap_or_default();
			s.lines().map(String::from).collect()
		};
		assert!(wait(|| lines().len() == 3));
		let lines = lines();
		assert_eq!(
			lines[0],
			"Uptime: 0:00:00           Requests___Packets____AvgLatency(us)_Peers_PeersLive_SendErrors_Ways____Sessions_Held___Evicted"
		);
		// Nothing has come in.
		assert!(lines[1].starts_with('['));
		let values: Vec<&str> = lines[1][26..].split_whitespace().collect();
		assert_eq!(values.len(), 10);
		assert_eq!(values[..3], ["0", "0", "-"]);
		// The one it was told of is known of, and has not answered; and
		// nothing has failed to be sent. Nor is anything held for
		// others, or let go to make room.
		assert_eq!(values[3..6], ["1", "0", "0"]);
		assert_eq!(values[6..], ["0", "0", "0", "0"]);
		assert_eq!(lines[2], "-".repeat(121));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_counts() {
		// Each datagram that is taken is counted, and how long it took.
		let dir = fresh("server_counts");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		opened.listener.set_read_timeout(Some(PATIENCE)).unwrap();
		let (updates, _queue) = updates(100);
		// With room for one request to wait to be logged.
		let (requests, _requests_queue) = request::channel(1);
		let stats = Arc::new(Stats::default());
		let mut listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::clone(&stats),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: None,
			debug: false,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::default(),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let mut datagram = [0u8; 100];
		for _ in 0..10 {
			sender.send_to(b"hello", addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
		}
		// All ten, though nine of them were not logged.
		let counts = stats.counts();
		assert_eq!((counts.packets, counts.requests), (10, 10));
		assert!(counts.latency < 5_000_000);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_tick() {
		// What the thread that keeps the time does each second, done
		// here at times of the test's own choosing: a peer that the node
		// is told of is tried, and when it has answered and then gone
		// quiet, is asked whether it is there, and at last given up.
		let dir = fresh("server_tick");
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		let timeout = Some(PATIENCE);
		peer.set_read_timeout(timeout).unwrap();
		let peer_addr = peer.local_addr().unwrap();
		let mut config = local();
		config.peers = vec![peer_addr];
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		opened.listener.set_read_timeout(timeout).unwrap();
		let (updates, queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("tick"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: None,
			debug: false,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::default(),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		let mut datagram = [0u8; 100];
		let mut received = |peer: &UdpSocket| {
			let (len, _) = peer.recv_from(&mut datagram).unwrap();
			Message::decode(&datagram[..len]).unwrap()
		};

		// The first tick tries it, and it answers.
		let start = crate::time::now();
		listener.tick(start);
		let Message::Hello { cookie, .. } = received(&peer) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [5; 32],
			echo: cookie,
			cookie: [0; 16],
		};
		peer.send_to(&ack.encode(), listener.socket.local_addr().unwrap())
			.unwrap();
		let mut taken = [0u8; 100];
		listener.receive_one(&mut taken).unwrap();
		assert_eq!(received(&peer).name(), "GET_PEERS");
		assert_eq!(listener.peers.len(), 1);
		// A new peer is handed to the thread that writes.
		assert!(matches!(&queue.now()[..], [Update::Peer(addr, _)] if *addr == peer_addr));

		// Nothing more is sent until it has been quiet for a while. Then
		// it is sent PING three times, and answers none of them: with a
		// HELLO after each but the first, as it may be there and have
		// this node for a peer no longer. How long
		// it has been quiet is counted from when its answer was taken,
		// which is a little after the tick that tried it.
		let start = listener.peers.peers()[0].1.last_seen;
		peer.set_nonblocking(true).unwrap();
		for second in 1..30 {
			listener.tick(start + second * 1000);
		}
		assert!(peer.recv_from(&mut taken).is_err());
		peer.set_nonblocking(false).unwrap();
		for second in [30, 50, 70] {
			listener.tick(start + second * 1000);
			assert_eq!(received(&peer).name(), "PING");
			if second > 30 {
				assert_eq!(received(&peer).name(), "HELLO");
			}
		}
		assert_eq!(listener.peers.len(), 1);
		listener.tick(start + 90_000);
		assert_eq!(listener.peers.len(), 0);
		// It is known of still, and is tried again.
		assert_eq!(listener.peers.known_len(), 1);
		listener.tick(start + 92_000);
		assert_eq!(received(&peer).name(), "HELLO");

		// Its coming and its going are in the main log.
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let told: Vec<&str> = s
			.lines()
			.filter_map(|line| line.split_once("] Peer "))
			.map(|(_, rest)| rest)
			.collect();
		assert_eq!(
			told,
			[
				format!("{} connected: node 0505050505050505", peer_addr),
				format!("{} disconnected: node 0505050505050505", peer_addr),
			]
		);
		// And nothing more was handed to be written.
		assert_eq!(queue.now(), []);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_stops() {
		// What the node stops with when a thread of it has: the error of
		// the thread, which the thread has told of, or, if it stopped
		// with none, that it is a fault, which is told of here.
		let dir = fresh("server_stops");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		// Before the server is open there is no log to tell in.
		let err = server.failed("Nothing", Code::StoreCorrupt.into());
		assert_eq!(err.code(), Code::StoreCorrupt);
		assert!(!dir.join("main.log").exists());
		// Nor can it run: it is to be opened first.
		let other = dir.join("other");
		fs::create_dir_all(&other).unwrap();
		let opened = Server::new(local(), other.clone(), other).open().unwrap();
		assert_eq!(server.run(opened).err().unwrap().code(), Code::Fault);

		let _opened = server.open().unwrap();
		let told = || {
			let s = fs::read_to_string(dir.join("main.log")).unwrap();
			let stopped = "] A thread of the server stopped: a fault in the program";
			s.lines().filter(|line| line.ends_with(stopped)).count()
		};
		let err = server.stopped(Ok(Err(Code::StoreCorrupt.into())));
		assert_eq!((err.code(), told()), (Code::StoreCorrupt, 0));
		let err = server.stopped(Ok(Ok(())));
		assert_eq!((err.code(), told()), (Code::Fault, 1));
		// All the threads are gone, and none said why.
		let (sender, results) = mpsc::channel();
		drop(sender);
		let err = server.stopped(results.recv());
		assert_eq!((err.code(), told()), (Code::Fault, 2));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_starts() {
		// A node that cannot be opened does not start, and says why.
		let dir = fresh("server_starts");
		let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
		let mut config = local();
		config.listener = taken.local_addr().unwrap();
		let mut server = Server::new(config, dir.clone(), dir.clone());
		assert!(server.start().is_err());
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let cannot = format!("] Cannot listen on udp {}: ", config_addr(&taken));
		assert!(s.contains(&cannot), "{}", s);
		assert!(!s.contains("Server is ready!"));

		// One that can be runs until a thread of it stops, which none
		// does here: it is left to run.
		let dir = fresh("server_starts_runs");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		thread::spawn(move || server.start());
		let ready = || {
			let s = fs::read_to_string(dir.join("main.log")).unwrap_or_default();
			s.contains("] Server is ready!")
		};
		assert!(wait(ready));
		let _ = fs::remove_dir_all(&dir);
	}

	/// The address of `socket`.
	fn config_addr(socket: &UdpSocket) -> SocketAddr {
		socket.local_addr().unwrap()
	}

	#[test]
	fn server_came() {
		// A wait on the socket that ends with no datagram, and with no
		// fault of the socket, is begun again. Any other error stops
		// the thread.
		let from: SocketAddr = "10.1.2.3:4".parse().unwrap();
		assert_eq!(came(Ok((5, from))).unwrap(), Some((5, from)));
		for kind in [ErrorKind::ConnectionReset, ErrorKind::Interrupted] {
			assert_eq!(came(Err(kind.into())).unwrap(), None);
		}
		let err = came(Err(ErrorKind::PermissionDenied.into())).unwrap_err();
		assert_eq!(err.code(), Code::PermissionDenied);
	}

	#[test]
	fn server_came_goes_on_when_a_sent_datagram_died_on_its_way() {
		// A datagram that the node sent may die on its way, its time to
		// live spent, and the host that let it die tells the node so.
		// Windows hands that to the next wait on the socket as an error
		// of its own (WSAENETRESET, 10052), which is of no kind that the
		// standard library has a name for. It is no fault of the socket,
		// and anybody that the node sends a datagram to can have it told:
		// so the wait is begun again, and the thread does not stop, as
		// the node stops with the first thread that does.
		const WSAENETRESET: i32 = 10052;
		let died = io::Error::from_raw_os_error(WSAENETRESET);
		let waits_again = came(Err(died)).map_err(|err| err.code());
		assert_eq!(
			waits_again,
			Ok(None),
			"a datagram that died on its way stops the thread that waits on the socket"
		);
	}

	#[test]
	fn server_came_goes_on_when_a_sent_datagram_found_no_way_to_its_host() {
		// A datagram that the node sent may find no way to the host that
		// it is for, or to the network that the host is of: a peer is
		// gone, and the last router before it says so, as routers do
		// every day with no ill meant, and as anybody that the node sends
		// a datagram to can have said. A system that hands such word to
		// the next wait on the socket hands it as an error of one of
		// these two kinds (on Windows WSAEHOSTUNREACH, 10065, and
		// WSAENETUNREACH, 10051). It is no more a fault of the socket
		// than a port that nobody listens at, or a time to live that was
		// spent: so the wait is begun again, and the thread does not
		// stop, as the node stops with the first thread that does.
		for kind in [ErrorKind::HostUnreachable, ErrorKind::NetworkUnreachable] {
			let waits_again = came(Err(kind.into())).map_err(|err| err.code());
			assert_eq!(
				waits_again,
				Ok(None),
				"a datagram that found no way ({:?}) stops the thread that waits on the socket",
				kind
			);
		}
		// (And as Windows itself gives them, by their numbers: which are
		// of those kinds there, and of no kind elsewhere.)
		#[cfg(windows)]
		for number in [10065, 10051] {
			let found_no_way = io::Error::from_raw_os_error(number);
			let waits_again = came(Err(found_no_way)).map_err(|err| err.code());
			assert_eq!(
				waits_again,
				Ok(None),
				"a datagram that found no way ({}) stops the thread that waits on the socket",
				number
			);
		}
	}

	#[test]
	fn server_came_goes_on_when_the_system_is_short_for_a_moment() {
		// The system may fail a wait on the socket for what is its own
		// state at that moment, and nothing of the socket's: the network
		// is down (WSAENETDOWN on Windows, which its `recvfrom` is said
		// to give), or there is no memory to hand a datagram over with
		// (ENOMEM, which `recv` is said to give elsewhere). The socket is
		// as it was, and datagrams come to it again when the moment is
		// past: so the wait is begun again. A node that stopped here
		// would be down until somebody started it, for what was over in
		// a second.
		for kind in [ErrorKind::NetworkDown, ErrorKind::OutOfMemory] {
			let waits_again = came(Err(kind.into())).map_err(|err| err.code());
			assert_eq!(
				waits_again,
				Ok(None),
				"what the system lacked for a moment ({:?}) stops the thread that waits on the socket",
				kind
			);
		}
	}

	#[test]
	fn server_came_goes_on_however_many_sent_datagrams_died_running() {
		// Whoever can have the node told once that a datagram of its own
		// died on its way, or found nobody there, can have it told as
		// often as he will, one upon another, with no datagram come
		// between: each costs him a packet. So such word is not counted
		// against the socket, to stop the thread when there has been
		// much of it running, any more than the first of it stops the
		// thread: ten thousand running, of the two that Windows tells of
		// this way, and the wait is begun again after every one.
		const WSAENETRESET: i32 = 10052;
		let told = 10_000;
		let waited_again = (0..told)
			.filter(|at| {
				let died: io::Error = match at % 2 {
					0 => io::Error::from_raw_os_error(WSAENETRESET),
					_ => ErrorKind::ConnectionReset.into(),
				};
				matches!(came(Err(died)), Ok(None))
			})
			.count();
		assert_eq!(
			waited_again, told,
			"the thread that waits on the socket stops when datagrams that it sent die one upon another"
		);
	}

	/// The lines of the main log in `dir` that tell of a peer, each from
	/// the address of the peer on.
	fn of_peers(dir: &Path) -> Vec<String> {
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		s.lines()
			.filter_map(|line| line.split_once("] Peer "))
			.map(|(_, rest)| String::from(rest))
			.collect()
	}

	#[test]
	fn server_acts() {
		// A peer that had to make room for the one that came, and an
		// address that had to make room for it in the store, are told
		// of, and the address is taken out of the store.
		let dir = fresh("server_acts");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let (mut listener, queue) = by_hand(&mut server, opened);
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		let peer = Peer {
			id: [7; 32],
			last_seen: 1000,
			sought: false,
		};
		let outcome = Outcome {
			dropped: Some((addr(1), peer)),
			forget: Some(addr(2)),
			..Outcome::default()
		};
		let mut request = Request::new(0, addr(3), 70);
		listener.act(&mut request, outcome);
		assert_eq!(
			of_peers(&dir),
			[
				"10.0.0.1:1 disconnected to make room: node 0707070707070707",
				"10.0.0.1:2 forgotten: the store is full",
			]
		);
		assert_eq!(queue.now(), [Update::Forget(addr(2))]);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_forgets() {
		// An address that the store has, and that has not been seen for
		// too long, is forgotten: it is told of, and taken out of the
		// store.
		let dir = fresh("server_forgets");
		let addr: SocketAddr = "10.0.0.1:1".parse().unwrap();
		let now = crate::time::now();
		let mut store = Store::open(&dir.join("store")).unwrap();
		let mut txn = store.begin();
		let peer = Peer {
			id: [7; 32],
			last_seen: now,
			sought: false,
		};
		peers::save(&mut txn, &addr, &peer).unwrap();
		txn.commit().unwrap();
		drop(store);

		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let (mut listener, queue) = by_hand(&mut server, opened);
		assert_eq!(listener.peers.known_len(), 1);
		listener.tick(now + 1000);
		assert_eq!(of_peers(&dir), Vec::<String>::new());
		// A hundred years on, when it has been tried as often as any is
		// and has not answered: but with no peer at all, the node keeps
		// it, as it is the node that is cut off.
		let later = now + 100 * 365 * 86_400_000;
		for second in 0..3600 {
			listener.tick(later + second * 1000);
		}
		assert_eq!(listener.peers.known_len(), 1);
		assert_eq!(of_peers(&dir), Vec::<String>::new());
		// With another peer, which says that it is there now and then,
		// it is forgotten.
		let other = Peers::new([9; 32], [109; 32]);
		let (at, us): (SocketAddr, SocketAddr) =
			("10.0.0.9:9".parse().unwrap(), "10.0.0.2:2".parse().unwrap());
		let ours = Arc::clone(&listener.peers);
		let met = |now: u64| {
			let mut queue = vec![(at, us, other.hello(&us, now))];
			while let Some((from, to, message)) = queue.pop() {
				let (node, back) = match to == us {
					true => (&*ours, at),
					false => (&other, us),
				};
				for (_, message) in node.handle(from, message, now).send {
					queue.push((to, back, message));
				}
			}
		};
		let later = later + 3600 * 1000;
		for second in 0..3600 {
			if second % 20 == 0 {
				met(later + second * 1000);
			}
			listener.tick(later + second * 1000);
			if listener.peers.known_len() == 1 {
				break;
			}
		}
		assert_eq!(listener.peers.len(), 1);
		assert_eq!(listener.peers.known_len(), 1);
		let told = of_peers(&dir);
		assert_eq!(told.len(), 1, "{:?}", told);
		assert!(told[0].starts_with("10.0.0.1:1 forgotten: not seen for "));
		assert!(queue.now().contains(&Update::Forget(addr)));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_send_fails() {
		// A message that cannot be sent is counted, and the node goes
		// on: a socket of IPv4 cannot send to an address of IPv6.
		let dir = fresh("server_send_fails");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let (mut listener, _queue) = by_hand(&mut server, opened);
		listener.debug = true;
		let message = Message::HelloAck {
			id: [5; 32],
			echo: [1; 16],
			cookie: [2; 16],
		};
		let nowhere: SocketAddr = "[::1]:9".parse().unwrap();
		assert_eq!(listener.send(nowhere, &message), None);
		assert_eq!(listener.stats.counts().send_errors, 1);
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		let sent = listener.send(peer.local_addr().unwrap(), &message);
		assert_eq!(sent, Some(message.encode().len()));
		assert_eq!(listener.stats.counts().send_errors, 1);
		// With `debug` set, each is in the main log.
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let not_sent = "] thread 0: HELLO_ACK to [::1]:9 not sent: ";
		assert_eq!(s.lines().filter(|l| l.contains(not_sent)).count(), 1);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_main_log_not_rotated() {
		// A main log that cannot be put aside is written all the same,
		// and is not one that cannot be written.
		let dir = fresh("server_main_log_not_rotated");
		let mut log = MainLog::new(Config {
			path: dir.join("main.log"),
			max_age: 0,
			max_size: 10,
			sync: true,
		});
		log.log("one");
		// The file is taken away, so that there is none to put aside.
		fs::rename(dir.join("main.log"), dir.join("away")).unwrap();
		log.log("two");
		assert!(!log.failing.load(Ordering::Relaxed));
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(s.ends_with("] two\n"), "{}", s);
		assert_eq!(s.lines().count(), 1);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_store_unusable() {
		// A store that cannot be opened keeps the node from starting,
		// and it is told what could not be opened, and why.
		let dir = fresh("server_store_unusable");
		fs::write(dir.join("store"), vec![7; 20_000]).unwrap();
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let err = server.start().unwrap_err();
		assert_eq!(err.code(), Code::StoreCorrupt);
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let cannot = format!(
			"] Cannot open the store '{}': ",
			dir.join("store").display()
		);
		assert!(s.lines().last().unwrap().contains(&cannot), "{}", s);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_stat_log_fails() {
		// A log of statistics that cannot be written does not stop the
		// node: it is told of in the main log.
		let dir = fresh("server_stat_log_fails");
		let mut config = local();
		config.stat_log = Some(dir.join("missing").join("stat.log"));
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let told = || {
			let s = fs::read_to_string(dir.join("main.log")).unwrap();
			s.contains("] Stat log cannot be written: ")
		};
		assert!(wait(told));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_stored_peers_trimmed() {
		// A store with more peers than it is to have, as when that is
		// set lower than it was, is left with those seen last.
		let dir = fresh("server_stored_peers_trimmed");
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		let mut store = Store::open(&dir.join("store")).unwrap();
		let mut txn = store.begin();
		for n in 1..=10u16 {
			let peer = Peer {
				id: [n as u8; 32],
				// The odd ones later than the even.
				last_seen: 1000 + (n as u64 % 2) * 100 + n as u64,
				sought: false,
			};
			peers::save(&mut txn, &addr(n), &peer).unwrap();
		}
		txn.commit().unwrap();
		drop(store);

		let mut config = local();
		config.max_stored_peers = 4;
		config.max_live_peers = 3;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		assert_eq!(opened.peers.known_len(), 4);
		let stored = peers::load(&opened.store).unwrap();
		let mut ports: Vec<u16> = stored.iter().map(|(addr, _)| addr.port()).collect();
		ports.sort();
		assert_eq!(ports, [3, 5, 7, 9]);
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let has = |text: &str| s.lines().any(|l| l.ends_with(text));
		assert!(has("] known_peers:             4"));
		assert!(has("] max_live_peers:          3"));
		assert!(has("] max_stored_peers:        4"));
		let _ = fs::remove_dir_all(&dir);
	}

	/// A network for the tests, which began at `began`: its work is
	/// quick, and every eight blocks are twice the work of the eight
	/// before, so that a node that mines is slow to find another in the
	/// end. (Not each block twice the one before: a test whose wallets
	/// take seconds to have their keys would begin, some fifteen blocks
	/// on, with each block that it waits for twice as long in coming as
	/// the last.)
	pub(super) fn network(began: u64) -> Network {
		let first = Target::of_zeros(4);
		Network {
			start: None,
			began,
			named: [7; 32],
			nonce: [0; 32],
			schedule: Schedule {
				spacing: 600,
				half_life: 4800,
				first,
				most: first,
			},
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

	/// A node of `network` that runs with its logs and its store in
	/// `dir`, makes itself known to `seeds`, and mines if `mine` is
	/// set.
	fn chain_node(
		dir: &Path,
		seeds: &[SocketAddr],
		network: Network,
		mine: bool,
	) -> (Server, Running, SocketAddr) {
		fs::create_dir_all(dir).unwrap();
		let mut config = local();
		config.peers = seeds.to_vec();
		config.request_logs_enabled = true;
		config.no_mine = !mine;
		let mut server = Server::new(config, dir.to_path_buf(), dir.to_path_buf());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, peers) = server.run(opened).unwrap();
		(server, Running { stopped, peers }, addr)
	}

	/// Waits until `done` is true, and for no more than half a minute:
	/// for what takes nodes some seconds to come to.
	/// The id of the wallet of `server`, once it is online: which is a
	/// little after the server is ready.
	fn online_id(server: &Server) -> Digest {
		let shared = server.chain().unwrap();
		let id = || chained(&shared).online.as_ref().map(|online| online.id());
		assert!(wait_long(|| id().is_some()));
		id().unwrap()
	}

	/// Has the miner of the node whose chain is `shared` make blocks
	/// until the chain is `height` high, and none after: and waits
	/// until it is. However long whoever waits is in seeing that it
	/// is, the chain is no higher: so nothing that is looked at after
	/// goes by how fast blocks are made, or how slow the machine is.
	fn mine_to(shared: &super::Shared, height: u32) {
		{
			let mut guard = chained(shared);
			(guard.mine_until, guard.mining) = (Some(height), true);
		}
		assert!(wait_long(|| chained(shared).chain.height() >= height));
		let mut guard = chained(shared);
		assert_eq!(guard.chain.height(), height);
		guard.mining = false;
	}

	fn wait_long(done: impl Fn() -> bool) -> bool {
		let deadline = Instant::now() + 2 * PATIENCE;
		while !done() && Instant::now() < deadline {
			sleep(Duration::from_millis(10));
		}
		done()
	}

	/// The height of the chain of `server`, and the id of its block at
	/// the height `height`.
	/// Gives `transaction` to the node of `server`, as its prompt
	/// does.
	///
	/// The tests give one while the node does not mine, and then have
	/// it mine, to see the next block have the transaction. A miner
	/// that was told to stop looks whether it is to mine between one
	/// run of tries and the next: told to mine again before it has
	/// looked, it would go on with the block that it had, which was
	/// built before this. So the miner of a node that is not to mine is
	/// waited for until it has looked, and stopped ([`Chained::idle`]).
	fn give(server: &Server, transaction: &Transaction) -> Result<Digest, Unwanted> {
		let shared = server.chain().unwrap();
		let stopped = || {
			let guard = chained(&shared);
			guard.mining || guard.idle
		};
		assert!(wait_long(stopped), "the miner did not stop");
		let console = server.console().expect("a node that runs");
		let submit = console.submit.expect("a node that takes transactions");
		submit(transaction.clone())
	}

	/// What a transaction made here leaves: more than the pool asks of
	/// one of its weight.
	pub(super) const LEFT: u64 = 1_000_000;

	pub(super) fn height(server: &Server) -> u32 {
		chained(&server.chain().unwrap()).chain.height()
	}

	/// Whether `body` is of a block whose first transaction is
	/// `transaction`, and whose others make `then` outputs after its:
	/// what it spends is what that spends, and what it makes begins
	/// with what that makes.
	fn begins(body: &Body, transaction: &Transaction, then: usize) -> bool {
		let made = transaction.outputs.len();
		body.spent == transaction.spends().collect::<Vec<u64>>()
			&& body.made.len() == made + then
			&& body.made[..made] == transaction.outputs
	}

	/// Copies the store and the state of `server`, which runs, to the
	/// directory `to`, as they were last written together: whether it
	/// did. The node has the files to itself, and where the system
	/// holds every other to that, no other can read them: so each is
	/// copied by the file as the node has it open.
	fn copied(server: &Server, to: &Path) -> Option<()> {
		let (stored, state) = server.updates.get()?.written()?;
		fs::create_dir_all(to).ok()?;
		stored.copy_file(&to.join(STORE_FILE)).ok()?;
		state.copy_file(&to.join(kept::STATE_FILE)).ok()
	}

	/// What was copied of a node of `network` ([`copied`]), opened: its
	/// store, and its state.
	fn opened_copy(copy: &Path, network: &Network) -> Option<(Store, Kept<FileBackend>)> {
		let store = Store::open(&copy.join(STORE_FILE)).ok()?;
		let kept = kept::open(copy, network.beginning().id(), chain::UNDO).ok()?;
		Some((store, kept))
	}

	/// The state in the directory `dir`, as a node whose chain begins with
	/// the header `first` opens it.
	fn state_in(dir: &Path, first: Digest) -> Kept<FileBackend> {
		kept::open(dir, first, chain::UNDO).unwrap()
	}

	pub(super) fn block_at(server: &Server, height: u32) -> Option<[u8; 32]> {
		chained(&server.chain().unwrap()).chain.at(height)
	}

	#[test]
	fn server_chain() {
		// One node mines, and another that is told of it comes to its
		// chain: over their sockets, each with its threads.
		let dir = fresh("server_chain");
		let network = network(time::now() / 1000);
		let (miner, _mining, addr) = chain_node(&dir.join("miner"), &[], network, true);
		assert!(wait_long(|| height(&miner) >= 6));
		let (follower, following, _) = chain_node(&dir.join("follower"), &[addr], network, false);
		assert!(wait_long(|| following.peers.len() == 1));
		let same = |at: u32| {
			block_at(&follower, at).is_some() && block_at(&follower, at) == block_at(&miner, at)
		};
		assert!(wait_long(|| same(6)));
		// With the miner at rest, they keep to one chain, to its last
		// block.
		chained(&miner.chain().unwrap()).mining = false;
		assert!(wait_long(
			|| height(&follower) == height(&miner) && same(height(&miner))
		));
		// Each tells in its main log of what it did.
		let log = |name: &str| fs::read_to_string(dir.join(name).join("main.log")).unwrap();
		let told = log("miner");
		assert!(told.contains("] Mined block 1: "), "{}", told);
		assert!(told.contains("] Chain is at height 6: block "), "{}", told);
		// The follower tells of each time that its chain is another:
		// which is not at every height, as blocks that wait for one
		// before them are applied with it.
		let last = format!("] Chain is at height {}: block ", height(&miner));
		assert!(wait_long(|| log("follower").contains(&last)));
		// And the follower did not mine: nor is its chain its own.
		assert!(!log("follower").contains("Mined block"));
		// The miner made its table of the work before its first
		// block, and kept it with its data: the follower, which does
		// not mine, has none.
		let kept = dir.join("miner").join("pow.table");
		let making = "] Making the work table: 64 items, 4 KiB: no block is mined until it is made";
		let made = format!("64 items, 4 KiB, kept in '{}'", kept.display());
		let at = |what: &str| {
			told.find(what)
				.unwrap_or_else(|| panic!("{}: {}", what, told))
		};
		assert!(at(making) < at("] Work table made in "));
		assert!(at(&made) < at("] Mined block 1: "));
		let items = (fs::metadata(&kept).unwrap().len() - table::HEAD as u64) / table::ITEM as u64;
		assert!(items >= 64);
		let read = table::read(&kept, &network.work, 6).unwrap().unwrap();
		assert!(read.len() == 64 && read.sound(64, 0));
		assert!(!dir.join("follower").join("pow.table").exists());
		assert!(!log("follower").to_lowercase().contains("work table"));
		// Once the store has all of it, neither node has any of it in
		// mind: no output, no hash of the tree, no block. They are
		// read from the store when they are wanted.
		let last = height(&miner);
		for server in [&miner, &follower] {
			let shared = server.chain().unwrap();
			assert!(wait_long(|| chained(&shared).chain.in_mind() == (0, 0)));
			let guard = chained(&shared);
			let first = guard.chain.at(1).unwrap();
			assert!(guard.chain.has(&first) && guard.chain.block(&first).is_some());
			let body = guard.chain.body(&first).unwrap();
			assert_eq!((body.spent.len(), body.made.len()), (0, 1));
			assert!(guard.chain.outputs().record(0).is_some());
			assert_eq!(guard.chain.outputs().next(), u64::from(last));
		}
		// What each block did to the state was kept after the block,
		// by the miner and by the follower: a node that starts with
		// either's store is at its last block with no block applied
		// again. Here the blocks are taken out of a copy of the store
		// first, so that there are none to apply.
		let outputs = |server: &Server| {
			let shared = server.chain().unwrap();
			let guard = chained(&shared);
			(guard.chain.outputs().root(), guard.chain.outputs().next())
		};
		for (name, server) in [("miner", &miner), ("follower", &follower)] {
			let copy = dir.join(format!("{}.copy", name));
			let read = || {
				copied(server, &copy)?;
				let (mut store, kept) = opened_copy(&copy, &network)?;
				let mut txn = store.begin();
				for at in 1..=last {
					chain::forget_body(&mut txn, &block_at(&miner, at)?).ok()?;
				}
				txn.commit().ok()?;
				let loaded = chain::load(&store, kept.state(), network, None).ok()?;
				let state = &loaded.chain;
				let had = (state.outputs().root(), state.outputs().next());
				Some((loaded.bodies, state.height(), state.best(), had))
			};
			let ours = (0, last, block_at(&miner, last).unwrap(), outputs(&miner));
			assert!(wait_long(|| read() == Some(ours)), "{}: {:?}", name, read());
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_consensus() {
		// A miner votes for a consensus file, which it holds: a node
		// that follows counts the votes, asks the miner for the file,
		// which is some parts long, and holds it too.
		let dir = fresh("server_consensus");
		let network = network(time::now() / 1000);
		let (miner, _mining, addr) = chain_node(&dir.join("miner"), &[], network, true);
		let relay = |at: u32| {
			let id = consensus::file_hash(&at.to_le_bytes());
			format!(
				"relay {} relay{}.example.org:3737\n",
				crate::address::encode(&id),
				at
			)
		};
		let relays: String = (0..40).map(relay).collect();
		let text = format!("# the relays\nmode onion\n{}", relays);
		assert!(text.len() > 2 * message::PART_LEN);
		let path = dir.join("consensus.txt");
		fs::write(&path, &text).unwrap();
		let hash = consensus::file_hash(text.as_bytes());
		let told = miner
			.console()
			.unwrap()
			.run(&format!("leaf-file 0 {}", path.display()));
		assert!(
			matches!(&told, console::Reply::Said(said) if said.contains("with 40 relays")),
			"{:?}",
			told
		);
		let voted = |server: &Server| {
			let shared = server.chain().unwrap();
			let guard = chained(&shared);
			let (running, _, _) = guard.consensus.votes();
			running.counts.first().map(|counted| counted.0)
		};
		assert!(wait_long(|| voted(&miner) == Some(hash)));
		let (follower, following, _) = chain_node(&dir.join("follower"), &[addr], network, false);
		assert!(wait_long(|| following.peers.len() == 1));
		let held = || {
			let shared = follower.chain().unwrap();
			let guard = chained(&shared);
			guard.consensus.file(&guard.chain, &hash)
		};
		assert!(wait_long(|| held() == Some(text.clone().into_bytes())));
		assert!(wait_long(|| voted(&follower) == Some(hash)));
		// The file is one request, of its parts, which are not: they
		// are counted as packets only, and have no line (the same as
		// decides whether a request is counted).
		let parts = text.len().div_ceil(message::PART_LEN);
		let line = format!(
			" FILE {} ({} parts) -> ",
			display::commas(text.len() as u64),
			parts
		);
		let logged = || requests(&dir.join("follower"));
		assert!(
			wait_long(|| logged().iter().any(|l| l.contains(&line))),
			"{:?}",
			logged()
		);
		assert!(
			!logged().iter().any(|l| l.contains(" PART ")),
			"{:?}",
			logged()
		);
		// And kept in its store.
		chained(&miner.chain().unwrap()).mining = false;
		let copy = dir.join("follower.copy");
		let read = || {
			copied(&follower, &copy)?;
			let store = Store::open(&copy.join(STORE_FILE)).ok()?;
			consensus::load_held(&store).ok()
		};
		assert!(wait_long(|| read() == Some(vec![hash])), "{:?}", read());
		let _ = fs::remove_dir_all(&dir);
	}

	/// A node of a chain of `network`, in `dir`, whose seeds are the
	/// nodes at `seeds`, by name: with a wallet and mining, or not, or
	/// a relay, with no wallet.
	fn wallet_node(
		dir: &Path,
		seeds: &[SocketAddr],
		network: Network,
		(mine, relay): (bool, bool),
	) -> (Server, Running, SocketAddr) {
		fs::create_dir_all(dir).unwrap();
		let mut config = local();
		let seed = |seed: &SocketAddr| format!("localhost:{}", seed.port());
		config.seeds = seeds.iter().map(seed).collect();
		(config.no_mine, config.no_wallet, config.relay) = (!mine, relay, relay);
		// The relay tells, in its main log, of each step of what it passes
		// on: so that where a payment stopped is seen, if one does.
		config.debug = relay;
		let mut server = Server::new(config, dir.to_path_buf(), dir.to_path_buf());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, peers) = server.run(opened).unwrap();
		(server, Running { stopped, peers }, addr)
	}

	#[test]
	fn server_fuzz() {
		// A node that relays, with a wallet, is sent a great many things
		// that are nearly messages, by a peer that it hears: every kind
		// of message, with a bit turned, cut short, made longer, and so
		// on, each with the cookie that has the node hear it. None of
		// them brings a thread of the node to a stop, and it answers
		// after them as it did before.
		let dir = fresh("server_fuzz");
		fs::create_dir_all(&dir).unwrap();
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		peer.set_read_timeout(Some(Duration::from_millis(200)))
			.unwrap();
		let mut config = local();
		// (The peer is one that the node was told of as it started: which
		// is never banned, whatever it sends.)
		config.peers = vec![peer.local_addr().unwrap()];
		(config.no_wallet, config.relay) = (false, true);
		// (With a log of requests: which says how many it heard.)
		config.request_logs_enabled = true;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network(time::now() / 1000));
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, _peers) = server.run(opened).unwrap();
		online_id(&server);
		// The peer makes itself known, and has the node's cookie.
		let mut datagram = [0u8; 65_535];
		let answer = |sent: &Message, wanted: &str| -> Option<Message> {
			let mut datagram = [0u8; 65_535];
			for _ in 0..50 {
				peer.send_to(&sent.encode(), addr).unwrap();
				while let Ok((len, _)) = peer.recv_from(&mut datagram) {
					let came = Message::decode(&datagram[..len]).ok();
					if came.as_ref().is_some_and(|came| came.name() == wanted) {
						return came;
					}
				}
			}
			None
		};
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		let Some(Message::HelloAck { cookie, .. }) = answer(&hello, "HELLO_ACK") else {
			panic!("no HELLO_ACK");
		};
		let get = Message::GetPeers {
			id: [9; 32],
			echo: cookie,
			cookie: [8; 16],
		};
		assert!(answer(&get, "PEERS").is_some());
		// Every kind of message, as it is sent: those of the chain with
		// the cookie where each has it, which is the same place in all.
		let mut samples = Vec::new();
		for message in crate::message::test::all() {
			let mut bytes = message.encode();
			if let Some(echo) = message.chain_echo() {
				assert_eq!(&bytes[6..22], echo);
				bytes[6..22].copy_from_slice(&cookie);
			}
			samples.push(bytes);
		}
		let sent = std::cell::Cell::new(0u64);
		let cookie = std::cell::Cell::new(cookie);
		// How many times the node was asked whether it hears the peer,
		// and how many times it did not answer.
		const PROBE_EVERY: u64 = 2048;
		let (probes, deaf) = (std::cell::Cell::new(0u64), std::cell::Cell::new(0u64));
		// Takes what the node has sent, without waiting for more: the
		// cookie of any HELLO_ACK is the peer's from then on. Whether a
		// message of the kind `wanted` was among it.
		let heard = |wanted: Option<&str>| -> bool {
			peer.set_nonblocking(true).unwrap();
			let (mut datagram, mut found) = ([0u8; 65_535], false);
			while let Ok((len, _)) = peer.recv_from(&mut datagram) {
				let Ok(came) = Message::decode(&datagram[..len]) else {
					continue;
				};
				found |= wanted == Some(came.name());
				if let Message::HelloAck { cookie: given, .. } = came {
					cookie.set(given);
				}
			}
			peer.set_nonblocking(false).unwrap();
			found
		};
		let (tries, _) = crate::testing::fuzz_params(3_000, 0);
		crate::testing::fuzz_decoder("a node", &samples, 3_000, |bytes| {
			let mut bytes = bytes.to_vec();
			// (Most as a peer that is heard sends them: so that what is
			// tried is taken, and not let fall at the first look.)
			if bytes.len() >= 22 && !sent.get().is_multiple_of(8) {
				bytes[..5].copy_from_slice(b"TABM\x01");
				bytes[6..22].copy_from_slice(&cookie.get());
			}
			sent.set(sent.get() + 1);
			let _ = peer.send_to(&bytes, addr);
			// What the node answers is let go of, so that it is not kept
			// from answering: and it is not sent more than it takes. (But
			// a cookie that it gives is kept: one of the things tried may
			// have it take the peer for a new one, and give it another.)
			if sent.get().is_multiple_of(16) {
				sleep(Duration::from_millis(1));
				heard(None);
			}
			// Now and then, whether the node hears the peer still is
			// looked at: it is asked for the peers that it knows, with
			// the cookie that the things tried are sent with, and is to
			// answer. A node that had let the peer go, or held it to be
			// another, would hear nothing of what is tried from then on,
			// and nothing that is tried would then show anything: and
			// this would be no test, though nothing in it failed. So
			// each time that it does not answer is counted, and there is
			// to be none. (The peer then makes itself known again, so
			// that the rest is tried of a peer all the same.)
			if sent.get().is_multiple_of(PROBE_EVERY) {
				probes.set(probes.get() + 1);
				let get = Message::GetPeers {
					id: [9; 32],
					echo: cookie.get(),
					cookie: [8; 16],
				};
				let answers = (0..40).any(|_| {
					let _ = peer.send_to(&get.encode(), addr);
					sleep(Duration::from_millis(5));
					heard(Some("PEERS"))
				});
				// (Not answered: it may be that the cookie that the peer
				// was last given was lost on its way, among the many
				// answers to what is tried, as where the system keeps few
				// datagrams for a socket, as Windows does. The peer makes
				// itself known again, and asks again: only if the node does
				// not answer then has it let the peer go.)
				let answers = answers || {
					let _ = (0..40).any(|_| {
						let _ = peer.send_to(&hello.encode(), addr);
						sleep(Duration::from_millis(5));
						heard(Some("HELLO_ACK"))
					});
					let get = Message::GetPeers {
						id: [9; 32],
						echo: cookie.get(),
						cookie: [8; 16],
					};
					(0..40).any(|_| {
						let _ = peer.send_to(&get.encode(), addr);
						sleep(Duration::from_millis(5));
						heard(Some("PEERS"))
					})
				};
				if !answers {
					deaf.set(deaf.get() + 1);
				}
			}
			Some(None)
		});
		// It answers still: and no thread of it has stopped.
		// (To a peer that makes itself known, as at the first.)
		while peer.recv_from(&mut datagram).is_ok() {}
		let Some(Message::HelloAck { cookie, .. }) = answer(&hello, "HELLO_ACK") else {
			panic!("the node answers no more");
		};
		let get = Message::GetPeers {
			id: [9; 32],
			echo: cookie,
			cookie: [8; 16],
		};
		assert!(answer(&get, "PEERS").is_some(), "the node answers no more");
		assert!(stopped.try_recv().is_err(), "a thread of the node stopped");
		// And it heard the peer all the while: each time that it was
		// asked, it answered.
		eprintln!(
			"asked {} times whether it hears the peer: {} unanswered",
			probes.get(),
			deaf.get()
		);
		assert_eq!(
			deaf.get(),
			0,
			"of {} times asked, the node did not hear the peer",
			probes.get()
		);
		let log = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(!log.contains("stopped"), "{}", log);
		// And it heard a good many of them, as messages of a peer: what
		// was tried was taken, and not all let fall as it came.
		// (In all the files of the log: it is put aside when it is of a
		// size, and the one written last may have little in it. They are
		// read a line at a time, and no further than shows it: they are
		// large, of very many tries.)
		let enough = (tries / 20).min(1000);
		let mut heard = 0u64;
		for entry in fs::read_dir(&dir).unwrap().flatten() {
			let name = entry.file_name();
			let name = name.to_string_lossy();
			if !name.starts_with("request.") || !name.ends_with(".log") || heard >= enough {
				continue;
			}
			let file = io::BufReader::new(fs::File::open(entry.path()).unwrap());
			let lines = io::BufRead::lines(file);
			heard += lines
				.map_while(Result::ok)
				.filter(|line| !line.contains("not heard") && !line.contains("not logged"))
				.take((enough - heard) as usize)
				.count() as u64;
		}
		// (Of very many, not all: some are lost on the way, and the log
		// leaves out what it has no room for.)
		assert!(heard >= enough, "{} heard of {}", heard, tries);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_paid_online() {
		// A wallet pays another online, through a relay that both have
		// for a seed: the slate goes to the wallet that is paid, its
		// answer comes back, and the payment is made. Once a block has
		// it, it is the other wallet's.
		let dir = fresh("server_paid_online");
		let network = network(time::now() / 1000);
		let (relay, _relaying, at) = wallet_node(&dir.join("relay"), &[], network, (false, true));
		let (alice, _mining, _) = wallet_node(&dir.join("alice"), &[at], network, (true, false));
		let (bob, _following, _) = wallet_node(&dir.join("bob"), &[at], network, (false, false));
		let id_of = online_id;
		let (alice_id, bob_id) = (id_of(&alice), id_of(&bob));
		assert_ne!(alice_id, bob_id);
		// Bob is reached at the relay: and says so.
		let relayed = relay.chain().unwrap();
		let reached = || {
			let guard = chained(&relayed);
			guard.relay.as_ref().unwrap().session(&bob_id).is_some()
		};
		assert!(wait_long(reached));
		let said = |server: &Server, line: &str| match server.console().unwrap().run(line) {
			console::Reply::Said(said) => said,
			other => panic!("{:?}", other),
		};
		assert_eq!(
			said(&bob, "address"),
			format!("{}\n", crate::address::encode(&bob_id))
		);
		let has = || said(&bob, "relays").contains(&format!("  {}  has it\n", at));
		assert!(wait_long(has), "{}", said(&bob, "relays"));
		let paid_as = format!(
			"Paid as {} (this wallet's address): reached at 1 of 1\n",
			crate::address::short(&bob_id)
		);
		assert!(
			said(&bob, "relays").starts_with(&paid_as),
			"{}",
			said(&bob, "relays")
		);
		assert!(said(&bob, "status").contains("Online:  reached at 1 of "));
		let none = "this node has no wallet: it was started with --no-wallet\n";
		assert_eq!(said(&relay, "address"), none);
		assert!(said(&relay, "status").contains("Relay:   sessions for "));
		// Alice has something to pay with: and, who mines, mines no more
		// until her payment is in her pool, so that the block that has it
		// is one begun after, whenever it comes.
		let alices = alice.console().unwrap().wallet.unwrap();
		assert!(wait_long(|| purse(&alices).balance().spendable >= 10 * COIN));
		mining(&alice, false);
		// What is no wallet's address is not paid.
		let told = said(&alice, "pay 3 nobody");
		assert_eq!(told, "'nobody' is no address (tab1…) and no @name\n");
		let told = said(
			&alice,
			&format!("pay 3 {} 1 \"deposit 7\"", crate::address::encode(&bob_id)),
		);
		let to = crate::address::short(&bob_id);
		assert!(told.starts_with("Payment "), "{}", told);
		let begun = format!(" begun: 3 to {}, leaving 1. ", to);
		assert!(told.contains(&begun), "{}", told);
		let payment = &told["Payment ".len()..][..8];
		// Bob is told that it came, and Alice that he answered it, and
		// that she sent it: each as it comes.
		let log =
			|name: &str| fs::read_to_string(dir.join(name).join("main.log")).unwrap_or_default();
		// (What each node told of, if this does not come to pass: to see
		// where it stopped.)
		let logs = || {
			let names = ["alice", "bob", "relay"];
			let told = |name: &&str| format!("--- {}\n{}", name, log(name));
			names.iter().map(told).collect::<Vec<_>>().join("\n")
		};
		let received = format!(
			"] Payment {} received: 3 to this wallet, unverified until a block has it",
			payment
		);
		assert!(wait_long(|| log("bob").contains(&received)), "{}", logs());
		let answered = format!(
			"] Payment {} answered by wallet {}: signed and sent, transaction ",
			payment, to
		);
		assert!(wait_long(|| log("alice").contains(&answered)), "{}", logs());
		let passed = format!(
			"] Payment {} passed on to wallet {}: its answer is waited for",
			payment, to
		);
		assert!(log("alice").contains(&passed), "{}", logs());
		mining(&alice, true);
		// And once a block has it, it is Bob's: and each is told that
		// a block has it.
		let bobs = bob.console().unwrap().wallet.unwrap();
		let paid = || purse(&bobs).balance().spendable == 3 * COIN;
		assert!(wait_long(paid), "{:?}", purse(&bobs).balance());
		assert_eq!(purse(&bobs).balance().unverified, 0);
		assert!(wait_long(
			|| log("bob").contains("] Received 3 to this wallet: in block ")
		));
		assert!(wait_long(|| log("alice").contains("] Sent 3: transaction ")));
		assert_eq!(purse(&alices).begun(), 0);
		// Alice has its proof: Bob's word that he was paid, for the note.
		let proven = || {
			purse(&alices)
				.payments()
				.values()
				.any(|payment| payment.proven)
		};
		assert!(wait_long(proven));
		let proof = (purse(&alices).payments().values().next().unwrap().proof).clone();
		let alice_id = purse(&alices).online_id();
		assert_eq!(proof.parties(), Some((alice_id, bob_id)));
		let header = {
			let shared = alice.chain().unwrap();
			let guard = chained(&shared);
			*guard
				.chain
				.header(&guard.chain.at(proof.at).unwrap())
				.unwrap()
		};
		assert_eq!(proof.check(&header.before, &header.statement), Ok(()));
		assert!(said(&bob, "txs").contains(", for \"deposit 7\""));
		let _ = fs::remove_dir_all(&dir);
	}

	/// Has `server` mine, or not. Not mining, no block of its own comes:
	/// one that it was making is let go ([`Listener::mine`]). So a test
	/// that wants a transaction in the next block has the miner stop,
	/// gives it, and has it mine again: the block it then makes is begun
	/// with the transaction in the pool, whenever it comes.
	pub(super) fn mining(server: &Server, on: bool) {
		{
			// (On, it goes on until it is told to stop: whatever height
			// it was held to before.)
			let shared = server.chain().unwrap();
			let mut guard = chained(&shared);
			(guard.mining, guard.mine_until) = (on, None);
		}
		let looked = || on || chained(&server.chain().unwrap()).idle;
		assert!(wait_long(looked), "the miner did not stop");
	}

	/// A node of a chain of `network`, in `dir`, made known to `peers`,
	/// with a wallet: that mines or not, and relays or not.
	fn onion_node(
		dir: &Path,
		peers: &[SocketAddr],
		network: Network,
		(mine, relay): (bool, bool),
	) -> (Server, Running, SocketAddr) {
		fs::create_dir_all(dir).unwrap();
		let mut config = local();
		config.peers = peers.to_vec();
		(config.no_mine, config.no_wallet, config.relay) = (!mine, false, relay);
		let mut server = Server::new(config, dir.to_path_buf(), dir.to_path_buf());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, peers) = server.run(opened).unwrap();
		(server, Running { stopped, peers }, addr)
	}

	#[test]
	fn server_progress_lines() {
		// What a node that is behind tells of: a line for each of what
		// it waits on.
		let none = crate::sync::Progress::default();
		assert!(super::progress_lines(&none).is_empty());
		let all = crate::sync::Progress {
			headers: Some((12_000, 50_123)),
			state: Some((120, 480, 49_979)),
			blocks: Some((0, 50_123)),
		};
		assert_eq!(
			super::progress_lines(&all),
			[
				"Syncing headers: 12,000 of 50,123",
				"Syncing state: as of block 49,979, 120 of 480 pieces",
				"Syncing blocks: at 0 of 50,123",
			]
		);
		let asked = crate::sync::Progress {
			state: Some((0, 0, 177)),
			..none
		};
		assert_eq!(
			super::progress_lines(&asked),
			["Syncing state: as of block 177, asked for"]
		);
		// And when the taking of each begins and is done, with how long
		// it took: or that it stopped short.
		use crate::sync::{Phase, Taking};
		let ended = |taking, whole| Phase::Ended {
			taking,
			from: 1_200,
			to: 50_123,
			took: 61_250,
			whole,
		};
		let lines = [
			Phase::Begun(Taking::Headers, 1_200, 50_123),
			Phase::Begun(Taking::State, 49_979, 49_979),
			Phase::Begun(Taking::Blocks, 49_979, 50_123),
			ended(Taking::Headers, true),
			ended(Taking::State, true),
			ended(Taking::Blocks, true),
			ended(Taking::Headers, false),
		];
		assert_eq!(
			lines.map(|phase| super::phase_line(&phase)),
			[
				"Header sync started: from block 1,200 to 50,123",
				"State sync started: as of block 49,979",
				"Block sync started: from block 49,979 to 50,123",
				"Header sync complete: 48,923 headers, in 61.2 s",
				"State sync complete: as of block 50,123, in 61.2 s",
				"Block sync complete: 48,923 blocks, in 61.2 s",
				"Header sync stopped short: 48,923 headers, after 61.2 s",
			]
		);
	}

	#[test]
	fn server_paid_by_subname() {
		// A wallet is paid by a name under a name, through a relay that
		// all have for a seed: the wallet that the name is registered
		// to gives the name under it, the wallet that is given it is
		// reached by it at the relay, which holds its announcement with
		// the certificate after it, and what is paid to the name comes
		// to that wallet.
		let dir = fresh("server_paid_by_subname");
		let network = network(time::now() / 1000);
		let (relay, _relaying, at) = wallet_node(&dir.join("relay"), &[], network, (false, true));
		let (alice, _mining, _) = wallet_node(&dir.join("alice"), &[at], network, (true, false));
		let (bob, _following, _) = wallet_node(&dir.join("bob"), &[at], network, (false, false));
		let said = |server: &Server, line: &str| match server.console().unwrap().run(line) {
			console::Reply::Said(said) => said,
			other => panic!("{:?}", other),
		};
		let log =
			|name: &str| fs::read_to_string(dir.join(name).join("main.log")).unwrap_or_default();
		let logs = || {
			let names = ["alice", "bob", "relay"];
			let told = |name: &&str| format!("--- {}\n{}", name, log(name));
			names.iter().map(told).collect::<Vec<_>>().join("\n")
		};
		let bob_id = online_id(&bob);
		let relayed = relay.chain().unwrap();
		let held = |id: &Digest| {
			let guard = chained(&relayed);
			guard.relay.as_ref().unwrap().session(id).is_some()
		};
		assert!(wait_long(|| held(&bob_id)));
		// Alice registers a name: committed to in one block, and
		// revealed in a later one.
		let alices = alice.console().unwrap().wallet.unwrap();
		assert!(wait_long(|| purse(&alices).balance().spendable >= 10 * COIN));
		let told = said(&alice, "name-commit church");
		assert!(
			told.starts_with("Committed to the name 'church'"),
			"{}",
			told
		);
		let revealed = std::cell::Cell::new(false);
		let reveal = || {
			let done =
				revealed.get() || said(&alice, "name-reveal church").starts_with("Revealed ");
			revealed.set(done);
			done
		};
		assert!(wait_long(reveal), "{}", logs());
		let registered = "] Name 'church' registered: ";
		let known = || {
			["alice", "bob", "relay"]
				.iter()
				.all(|name| log(name).contains(registered))
		};
		assert!(wait_long(known), "{}", logs());
		// And gives Bob a name under it: which he is told of, and is
		// reached by at the relay.
		let address = crate::address::encode(&bob_id);
		// (Alice's wallet is online a little after her node is ready:
		// and it is as a wallet online that she gives a name.)
		online_id(&alice);
		let told = said(&alice, &format!("subname set bob@church {}", address));
		assert!(told.starts_with("Name bob@church given to "), "{}", told);
		let given = "] Name bob@church is this wallet's, given by wallet ";
		assert!(wait_long(|| log("bob").contains(given)), "{}", logs());
		let point = {
			let name = |text: &str| Name::new(text).unwrap();
			crate::subname::point(&name("bob"), &name("church"))
		};
		assert!(wait_long(|| held(&point)), "{}", logs());
		// What is paid to the name comes to Bob.
		mining(&alice, false);
		let told = said(&alice, "pay 3 bob@church");
		assert!(told.contains(" begun: 3 to bob@church "), "{}", told);
		let received = ": 3 to this wallet, unverified until a block has it";
		assert!(wait_long(|| log("bob").contains(received)), "{}", logs());
		mining(&alice, true);
		let bobs = bob.console().unwrap().wallet.unwrap();
		let paid = || purse(&bobs).balance().spendable == 3 * COIN;
		assert!(wait_long(paid), "{:?}\n{}", purse(&bobs).balance(), logs());
		// And Bob is told that a block has it, as of what is paid to his
		// address.
		let in_block = "] Received 3 to this wallet: in block ";
		assert!(wait_long(|| log("bob").contains(in_block)), "{}", logs());
		// What is paid to a name on the chain comes to the wallet that
		// it stands for, which is told of it likewise.
		let told = said(&bob, "pay 1 @church");
		assert!(told.contains(" begun: 1 to @church "), "{}", told);
		let received = ": 1 to this wallet, unverified until a block has it";
		assert!(wait_long(|| log("alice").contains(received)), "{}", logs());
		let in_block = "] Received 1 to this wallet: in block ";
		assert!(wait_long(|| log("alice").contains(in_block)), "{}", logs());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_paid_by_ways() {
		// Onion mode: three relays, each a node with a wallet, which a
		// consensus file in force lists by their wallets' ids. A wallet is
		// reached at a relay at the end of a way through others, and is
		// paid by another along ways of its own: the slate comes down the
		// way the wallet is reached by, and its answer back up the way it
		// was sent by. Nothing of either wallet is at the relays but by
		// ways.
		let dir = fresh("server_paid_by_ways");
		let network = network(time::now() / 1000);
		let (mut relays, mut addrs) = (Vec::new(), Vec::new());
		for at in 0..3 {
			let node = onion_node(
				&dir.join(format!("relay{}", at)),
				&addrs,
				network,
				(false, true),
			);
			addrs.push(node.2);
			relays.push(node);
		}
		let (alice, _mining, alice_at) =
			onion_node(&dir.join("alice"), &addrs, network, (true, false));
		let (bob, _following, _) = onion_node(&dir.join("bob"), &addrs, network, (false, false));
		let id_of = online_id;
		let lines: String = relays
			.iter()
			.map(|(server, _, addr)| {
				format!(
					"relay {} {}\n",
					crate::address::encode(&id_of(server)),
					addr
				)
			})
			.collect();
		let text = format!("# the relays of the test\nmode onion\n{}", lines);
		let all = relays.iter().map(|relay| &relay.0).chain([&alice, &bob]);
		for server in all {
			chained(&server.chain().unwrap())
				.consensus
				.force(text.as_bytes());
		}
		// Bob is reached at a relay, at the end of a way: and the relays
		// are where whoever pays him asks.
		let bob_id = id_of(&bob);
		let session = || {
			relays.iter().find_map(|(server, _, addr)| {
				let shared = server.chain().unwrap();
				let guard = chained(&shared);
				let session = guard.relay.as_ref()?.session(&bob_id)?.clone();
				Some((*addr, session))
			})
		};
		assert!(wait_long(|| session().is_some()));
		let (point, held) = session().unwrap();
		assert!(
			matches!(held.at, crate::relay::Where::Way(..)),
			"{:?}",
			held.at
		);
		assert!(addrs.contains(&point));
		let reached = chained(&alice.chain().unwrap()).reached_at(&bob_id);
		assert!(reached.contains(&point), "{:?}", reached);
		assert!(chained(&alice.chain().unwrap()).by_ways());
		// Alice pays him.
		let said = |server: &Server, line: &str| match server.console().unwrap().run(line) {
			console::Reply::Said(said) => said,
			other => panic!("{:?}", other),
		};
		// Bob's prompt says so: the relay, by its id, reached by a way.
		let relays_of_bob = || said(&bob, "relays");
		let by_way = format!("  {}  by a way, has it\n", point);
		assert!(
			wait_long(|| relays_of_bob().contains(&by_way)),
			"{}",
			relays_of_bob()
		);
		let alices = alice.console().unwrap().wallet.unwrap();
		assert!(wait_long(|| purse(&alices).balance().spendable >= 10 * COIN));
		// (Alice, who mines, mines no more until her payment is told of,
		// so that the block that has it is one begun after: whenever it
		// comes, on however slow a machine.)
		mining(&alice, false);
		let told = said(
			&alice,
			&format!("pay 3 {} 1", crate::address::encode(&bob_id)),
		);
		assert!(told.starts_with("Payment "), "{}", told);
		let payment = &told["Payment ".len()..][..8];
		// (What each node told of, if this does not come to pass: to see
		// where it stopped.)
		let log =
			|name: &str| fs::read_to_string(dir.join(name).join("main.log")).unwrap_or_default();
		let logs = || {
			let names = ["alice", "bob", "relay0", "relay1", "relay2"];
			let told = |name: &&str| format!("--- {}\n{}", name, log(name));
			names.iter().map(told).collect::<Vec<_>>().join("\n")
		};
		let received = format!("] Payment {} received: 3 to this wallet", payment);
		assert!(wait_long(|| log("bob").contains(&received)), "{}", logs());
		let to = crate::address::short(&bob_id);
		let sent = format!(
			"] Payment {} answered by wallet {}: signed and sent, transaction ",
			payment, to
		);
		assert!(wait_long(|| log("alice").contains(&sent)), "{}", logs());
		// The transaction goes out by a relay, which tells of it as its
		// own, and says so to Alice: and then it is mined.
		let alices_log = log("alice");
		let at = alices_log.find(&sent).unwrap() + sent.len();
		let transaction = alices_log[at..at + 16].to_string();
		let along = format!("] Transaction {} taken along a way", transaction);
		let relayed = ["relay0", "relay1", "relay2"];
		let told_of = || relayed.iter().any(|name| log(name).contains(&along));
		assert!(wait_long(told_of), "{}", logs());
		let published = || chained(&alice.chain().unwrap()).publishing.is_empty();
		assert!(wait_long(published), "{}", logs());
		mining(&alice, true);
		let bobs = bob.console().unwrap().wallet.unwrap();
		let paid = || purse(&bobs).balance().spendable == 3 * COIN;
		assert!(wait_long(paid), "{:?}\n{}", purse(&bobs).balance(), logs());
		// Nobody had it first from Alice's node.
		let given = format!("] Transaction {} taken: ", transaction);
		let given = alices_log.lines().find(|line| line.contains(&given));
		assert!(
			given.is_some_and(|line| line.contains(", given to the relay ")),
			"{}",
			logs()
		);
		let from_alice = format!("taken from {}", alice_at);
		let names = ["bob", "relay0", "relay1", "relay2"];
		assert!(
			!names.iter().any(|name| log(name).contains(&from_alice)),
			"{}",
			logs()
		);
		// Ways passed through the relays, and none of the wallets' nodes
		// is a relay of them.
		let through: usize = relays
			.iter()
			.map(|(server, _, _)| chained(&server.chain().unwrap()).routed.counts().0)
			.sum();
		assert!(through >= 2, "{}", through);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_wallet_password() {
		// A node whose wallet has a password is given it in a file: a new
		// wallet is locked under it, and the node opens it again with it,
		// and not with another. Nothing of its phrase is in the log.
		let dir = fresh("server_wallet_password");
		let file = dir.join("pass");
		fs::write(&file, "correct horse\nnot this line\n").unwrap();
		let mut config = local();
		config.no_wallet = false;
		config.password_file = Some(file.clone());
		let words = {
			let mut server = Server::new(config.clone(), dir.clone(), dir.clone());
			let wallet = server.open().unwrap().wallet.unwrap();
			assert!(wallet.locked());
			wallet.phrase("correct horse").unwrap()
		};
		{
			let mut again = Server::new(config.clone(), dir.clone(), dir.clone());
			assert!(again.open().unwrap().wallet.unwrap().locked());
		}
		// A file that others may read is warned of, and one that is its
		// owner's alone is not.
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let warned = |mode: u32| {
				fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
				let server = Server::new(config.clone(), dir.clone(), dir.clone());
				let warnings = server.warnings();
				warnings
					.iter()
					.any(|told| told.contains("the password file"))
			};
			assert!(warned(0o644) && warned(0o640) && !warned(0o600));
		}
		fs::write(&file, "wrong\n").unwrap();
		let mut wrong = Server::new(config.clone(), dir.clone(), dir.clone());
		let told = wrong.open().err().map(|err| err.code());
		assert_eq!(told, Some(Code::WalletPassword));
		drop(wrong);
		// With no file, and no terminal to ask at: not opened.
		config.password_file = None;
		let mut none = Server::new(config.clone(), dir.clone(), dir.clone());
		assert_eq!(
			none.open().err().map(|err| err.code()),
			Some(Code::NoTerminal)
		);
		drop(none);
		// Nor with none, where the node is told that there is none: and
		// it is not asked for.
		config.no_password = true;
		let mut none = Server::new(config.clone(), dir.clone(), dir.clone());
		assert_eq!(
			none.open().err().map(|err| err.code()),
			Some(Code::WalletPassword)
		);
		drop(none);
		// A wallet made by a node that is told so has no password, and is
		// opened again with none.
		let bare = dir.join("bare");
		fs::create_dir_all(&bare).unwrap();
		for _ in 0..2 {
			let mut server = Server::new(config.clone(), bare.clone(), bare.clone());
			assert!(!server.open().unwrap().wallet.unwrap().locked());
		}
		config.no_password = false;
		// Nor is a wallet made again from its words, which are asked for
		// at the terminal.
		config.restore = true;
		let elsewhere = dir.join("elsewhere");
		fs::create_dir_all(&elsewhere).unwrap();
		let mut restoring = Server::new(config, elsewhere.clone(), elsewhere.clone());
		let told = restoring.open().err().map(|err| err.code());
		assert_eq!(told, Some(Code::NoTerminal));
		assert!(!elsewhere.join(super::WALLET_FILE).exists());
		let log = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(
			!log.contains(&words) && !log.contains("correct horse"),
			"{}",
			log
		);
		let first = words.split(' ').take(3).collect::<Vec<_>>().join(" ");
		assert!(!log.contains(&first), "{}", log);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_seeds() {
		// A node that is given a seed by name looks it up, and makes
		// itself known to what it is.
		let dir = fresh("server_seeds");
		let (_seed, _seeding, addr) = node(&dir.join("seed"), &[]);
		let new = dir.join("new");
		fs::create_dir_all(&new).unwrap();
		let mut config = local();
		config.seeds = vec![format!("localhost:{}", addr.port())];
		let mut server = Server::new(config, new.clone(), new.clone());
		let opened = server.open().unwrap();
		let (_stopped, peers) = server.run(opened).unwrap();
		assert!(wait(|| peers.len() == 1));
		let log = fs::read_to_string(new.join("main.log")).unwrap();
		let told = format!(
			"] Seed localhost:{} is at 127.0.0.1:{}",
			addr.port(),
			addr.port()
		);
		assert!(log.contains(&told), "{}", log);
		let setting = format!("] seeds:                   localhost:{}", addr.port());
		assert!(log.contains(&setting), "{}", log);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_aux_leaves() {
		// A miner makes its blocks with the leaves that are set at its
		// prompt: their miner's bytes are the root of them. A node that
		// follows asks it for them, and has them, and tells of them at
		// its own prompt. And the miner's own are kept, for when it
		// starts again.
		let dir = fresh("server_aux_leaves");
		let network = network(time::now() / 1000);
		let (miner, _mining, addr) = chain_node(&dir.join("miner"), &[], network, true);
		assert!(wait_long(|| height(&miner) >= 2));
		let value = [0xab; 32];
		let console = miner.console().unwrap();
		console.run(&format!("leaf 3 {}", display::hex(&value)));
		let mut set = auxiliary::NONE;
		set[3] = value;
		let root = auxiliary::root(&set);
		// The first block that has them.
		let with = |server: &Server| {
			let shared = server.chain().unwrap();
			let guard = chained(&shared);
			let chain = &guard.chain;
			(1..=chain.height()).find_map(|at| {
				let id = chain.at(at)?;
				(chain.header(&id)?.aux == root).then_some((at, id))
			})
		};
		assert!(wait_long(|| with(&miner).is_some()));
		let (at, id) = with(&miner).unwrap();
		let first = block_at(&miner, 1).unwrap();
		let aux_of = |id: &Digest| {
			chained(&miner.chain().unwrap())
				.chain
				.header(id)
				.unwrap()
				.aux
		};
		assert_eq!(aux_of(&first), [0; 32]);
		let (follower, following, _) = chain_node(&dir.join("follower"), &[addr], network, false);
		assert!(wait_long(|| following.peers.len() == 1));
		let had = || {
			let shared = follower.chain().unwrap();
			let guard = chained(&shared);
			guard.aux.of(&guard.chain, &id)
		};
		assert!(wait_long(|| had() == Some(set)));
		let told = follower.console().unwrap().run(&format!("leaves {}", at));
		let lines = format!("   3: {}\n", display::hex(&value));
		assert!(
			matches!(&told, console::Reply::Said(said) if said.ends_with(&lines)),
			"{:?}",
			told
		);
		// Kept by both: the follower with the block, and the miner its
		// own too.
		chained(&miner.chain().unwrap()).mining = false;
		for (name, server) in [("miner", &miner), ("follower", &follower)] {
			let copy = dir.join(format!("{}.copy", name));
			let read = || {
				copied(server, &copy)?;
				let store = Store::open(&copy.join(STORE_FILE)).ok()?;
				let leaves = store.table(auxiliary::TABLE).ok()?.get(&id).ok()??;
				Some((
					auxiliary::from_bytes(&leaves)?,
					auxiliary::load_own(&store).ok()?,
				))
			};
			let own = if name == "miner" {
				set
			} else {
				auxiliary::NONE
			};
			assert!(
				wait_long(|| read() == Some((set, own))),
				"{}: {:?}",
				name,
				read()
			);
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_table() {
		// A miner reads its table of the work from the file that it
		// is told of, if it was kept there: and makes it again if what
		// is there is not the table.
		let dir = fresh("server_table");
		let network = network(time::now() / 1000);
		let node = |name: &str, file: &Path| {
			let dir = dir.join(name);
			let mut config = local();
			(config.no_mine, config.pow_table) = (false, Some(file.to_path_buf()));
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			let opened = server.open().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers })
		};
		let log = |name: &str| fs::read_to_string(dir.join(name).join("main.log")).unwrap();
		let tables = dir.join("tables");
		for name in ["kept", "wrong", "other", "cut"] {
			fs::create_dir_all(dir.join(name)).unwrap();
		}
		fs::create_dir_all(&tables).unwrap();
		// One that was kept: all of it.
		let whole = {
			let path = tables.join("whole");
			let mut made = Table::new(&network.work);
			let mut file = table::keep(&path, &made, false).unwrap();
			made.grow(6, |run, _| file.write_all(run)).unwrap();
			fs::read(&path).unwrap()
		};
		let kept = tables.join("kept.table");
		fs::write(&kept, &whole).unwrap();
		let (first, _first) = node("kept", &kept);
		assert!(wait_long(|| height(&first) >= 1));
		let told = log("kept");
		let read = format!("64 items, 4 KiB, from '{}'", kept.display());
		assert!(
			told.contains("] Work table read in ") && told.contains(&read),
			"{}",
			told
		);
		assert!(told.contains(&format!("] pow_table:               '{}'", kept.display())));
		let first_made = told.find("] Making the work table: ");
		assert!(
			first_made.is_none_or(|at| at > told.find("] Mined block 1: ").unwrap()),
			"{}",
			told
		);
		// It is where it was said to be, and not with the data.
		assert!(!dir.join("kept").join("pow.table").exists());
		chained(&first.chain().unwrap()).mining = false;

		// One with an item that is not as it is made: it is told of,
		// and the table is made again, and written over it.
		let wrong = tables.join("wrong.table");
		let mut bytes = whole.clone();
		bytes[table::HEAD + 9 * table::ITEM] ^= 1;
		fs::write(&wrong, &bytes).unwrap();
		let (second, _second) = node("wrong", &wrong);
		assert!(wait_long(|| height(&second) >= 1));
		chained(&second.chain().unwrap()).mining = false;
		let told = log("wrong");
		let again = format!(
			"] The work table '{}' is not as it is made: it is made again",
			wrong.display()
		);
		assert!(
			told.contains(&again) && !told.contains("] Work table read"),
			"{}",
			told
		);
		assert!(told.contains("] Work table made in "), "{}", told);
		let read = table::read(&wrong, &network.work, 6).unwrap().unwrap();
		assert!(read.len() == 64 && read.sound(64, 0));

		// A file that is something else is written over, with nothing
		// said of what it was.
		let other = tables.join("other.table");
		fs::write(&other, vec![7; 10_000]).unwrap();
		let (third, _third) = node("other", &other);
		assert!(wait_long(|| height(&third) >= 1));
		chained(&third.chain().unwrap()).mining = false;
		let told = log("other");
		assert!(told.contains("] Work table made in ") && !told.contains("is not as it is made"));
		let read = table::read(&other, &network.work, 6).unwrap().unwrap();
		assert!(read.len() == 64 && read.sound(64, 0));

		// And one that was being written when a node stopped is gone
		// on with from the items that it has.
		let cut = tables.join("cut.table");
		fs::write(&cut, &whole[..table::HEAD + 40 * table::ITEM + 3]).unwrap();
		let (fourth, _fourth) = node("cut", &cut);
		assert!(wait_long(|| height(&fourth) >= 1));
		chained(&fourth.chain().unwrap()).mining = false;
		let told = log("cut");
		let on =
			"] Making the work table: 64 items, 4 KiB, of which 40 are made: no block is mined";
		assert!(
			told.contains("40 items, 2.5 KiB, from '") && told.contains(on),
			"{}",
			told
		);
		let read = table::read(&cut, &network.work, 6).unwrap().unwrap();
		assert!(read.len() == 64 && read.sound(64, 0));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_worked() {
		// A miner makes sure of what its table finds, with no table:
		// that the header's mix is what its work comes to, and that it
		// meets the target.
		let network = network(1_000_000);
		let mut chain = Chain::new(network);
		let target = chain.target_after(&chain.best()).unwrap();
		let block = grown(&mut chain, 1_000_600);
		assert!(worked(&network.work, &target, &block.header));
		let mut other = block.header;
		other.mix[0] ^= 1;
		assert!(!worked(&network.work, &target, &other));
		let mut other = block.header;
		other.nonce[0] ^= 1;
		assert!(!worked(&network.work, &target, &other));
		assert!(!worked(
			&network.work,
			&Target::of_zeros(200),
			&block.header
		));
	}

	#[test]
	fn server_chain_proven() {
		// Nodes whose blocks are to have proofs: one mines, making each
		// block's proof beside its search, and another takes its blocks
		// with their proofs. A third, which finds no proof to be one,
		// takes the headers and none of the blocks.
		let dir = fresh("server_chain_proven");
		let network = network(time::now() / 1000);
		let node = |name: &str, seeds: &[SocketAddr], mine: bool, proofs: Arc<Stamped>| {
			let dir = dir.join(name);
			fs::create_dir_all(&dir).unwrap();
			let mut config = local();
			(config.peers, config.no_mine) = (seeds.to_vec(), !mine);
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			server.proofs = Some(proofs);
			let opened = server.open().unwrap();
			let addr = opened.listener.local_addr().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers }, addr)
		};
		let stamped = Stamped::new(true);
		let (miner, _mining, addr) = node("miner", &[], true, stamped.clone());
		assert!(wait_long(|| height(&miner) >= 4));
		let (follower, _following, _) = node("follower", &[addr], false, Stamped::new(true));
		let wary = Stamped::new(false);
		let (doubter, _doubting, _) = node("doubter", &[addr], false, wary.clone());
		let same = |at: u32| {
			block_at(&follower, at).is_some() && block_at(&follower, at) == block_at(&miner, at)
		};
		assert!(wait_long(|| same(4)));
		// The block that the follower has is the miner's, with its
		// proof.
		let fourth = block_at(&miner, 4).unwrap();
		let block = |server: &Server| chained(&server.chain().unwrap()).chain.block(&fourth);
		assert!(block(&miner).is_some() && block(&follower) == block(&miner));
		let (_, proof) = body::unpack(&block(&miner).unwrap()).unwrap();
		assert_eq!(proof.len(), 32);
		// Each block's proof was made with the proof of the block
		// before it: and the first with none.
		let made = stamped.made.lock().unwrap().clone();
		let with = |height: u32| {
			made.iter()
				.find(|(of, _)| *of == height)
				.map(|(_, was)| was.clone())
		};
		assert_eq!(with(1), Some(None));
		let first = block_at(&miner, 1).unwrap();
		let first = chained(&miner.chain().unwrap()).chain.proof(&first);
		assert!(first.is_some());
		assert_eq!(with(2), Some(first));
		// The miner tells of the proof with the block.
		let told = fs::read_to_string(dir.join("miner").join("main.log")).unwrap();
		assert!(
			told.contains("] Mined block 1: ") && told.contains(", proven in "),
			"{}",
			told
		);
		// The doubter has the header, was sent the block, checked its
		// proof, and has no block.
		let known = || {
			chained(&doubter.chain().unwrap())
				.chain
				.header(&fourth)
				.is_some()
		};
		assert!(wait_long(
			|| known() && wary.checks.load(Ordering::Relaxed) > 0
		));
		assert_eq!(height(&doubter), 0);
		chained(&miner.chain().unwrap()).mining = false;
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_ahead() {
		// Where the proofs of blocks are checked apart from the
		// chain, a block is applied to a copy of the chain's state
		// with the chain let go, and the chain takes what came of
		// that for its own: a miner's own blocks, and those that come
		// to a node that follows. The two are then at the same state,
		// as they are where each chain applies its blocks itself.
		let dir = fresh("server_chain_ahead");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let node = |name: &str, seeds: &[SocketAddr], mine: bool| {
			let dir = dir.join(name);
			fs::create_dir_all(&dir).unwrap();
			let mut config = local();
			(config.peers, config.no_mine) = (seeds.to_vec(), !mine);
			config.mine_to = Some(key.hash());
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			server.proofs = Some(Arc::new(Padded {
				size: 64,
				makes: Duration::ZERO,
				checks: Duration::ZERO,
			}));
			let opened = server.open().unwrap();
			let addr = opened.listener.local_addr().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers }, addr)
		};
		let (miner, _mining, addr) = node("miner", &[], true);
		let mining = miner.chain().unwrap();
		assert!(wait_long(|| height(&miner) >= 2));
		chained(&mining).mining = false;
		let (follower, _following, _) = node("follower", &[addr], false);
		let following = follower.chain().unwrap();
		assert!(wait_long(|| height(&follower) == height(&miner)));
		// A block that spends: the first block's reward.
		let given = chain::subsidy(1);
		let outputs = vec![Output {
			key: [3; 32],
			amount: given - LEFT,
			memo: [4; MEMO],
		}];
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), 0)], &outputs);
		let spend = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			outputs,
			..Transaction::default()
		};
		assert_eq!(give(&miner, &spend), Ok(id));
		let before = height(&miner);
		mine_to(&mining, before + 1);
		assert!(wait_long(|| height(&follower) == before + 1));
		let block = block_at(&follower, before + 1).unwrap();
		let body = chained(&following).chain.body(&block).unwrap();
		assert!(begins(&body, &spend, 1), "{:?}", body);
		// Every block of the miner's was applied so, and the last of
		// the follower's at the least: those that it began with may
		// have come more than one at once.
		let state = |shared: &Shared| {
			let guard = chained(shared);
			let chain = &guard.chain;
			let outputs = chain.outputs();
			let had = (outputs.root(), outputs.next(), outputs.record(0));
			(chain.adopted(), chain.height(), chain.best(), had)
		};
		let (mined, followed) = (state(&mining), state(&following));
		assert_eq!((mined.0, mined.3.2), (mined.1 as usize, None));
		assert!(followed.0 >= 1, "{}", followed.0);
		assert_eq!(
			(followed.1, followed.2, followed.3),
			(mined.1, mined.2, mined.3)
		);
		// And what the stores have is that state: a node that starts
		// from either is there.
		for (name, server) in [("miner", &miner), ("follower", &follower)] {
			let copy = dir.join(format!("{}.copy", name));
			let read = || {
				copied(server, &copy)?;
				let (store, kept) = opened_copy(&copy, &network)?;
				let proofs: Arc<dyn Proofs> = Arc::new(Padded {
					size: 64,
					makes: Duration::ZERO,
					checks: Duration::ZERO,
				});
				let loaded = chain::load(&store, kept.state(), network, Some(proofs)).ok()?;
				let (chain, outputs) = (&loaded.chain, loaded.chain.outputs());
				let had = (outputs.root(), outputs.next(), outputs.record(0));
				Some((chain.height(), chain.best(), had))
			};
			// (The miner's state as it is then: it may have made one
			// more before it was told to stop.)
			let ours = || {
				let (_, height, best, had) = state(&mining);
				Some((height, best, had))
			};
			assert!(wait_long(|| read() == ours()), "{}: {:?}", name, read());
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_relays() {
		// A transaction that is given to a node that does not mine is
		// told of to its peer, which asks for it, takes it into its own
		// pool, and mines it: and the block comes back to the first
		// node, whose pool then has it no longer.
		let dir = fresh("server_chain_relays");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let node = |name: &str, seeds: &[SocketAddr], mine: bool| {
			let dir = dir.join(name);
			fs::create_dir_all(&dir).unwrap();
			let mut config = local();
			(config.peers, config.no_mine) = (seeds.to_vec(), !mine);
			config.mine_to = Some(key.hash());
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			let opened = server.open().unwrap();
			let addr = opened.listener.local_addr().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers }, addr)
		};
		let (miner, _mining, addr) = node("miner", &[], true);
		let mining = miner.chain().unwrap();
		assert!(wait_long(|| height(&miner) >= 2));
		chained(&mining).mining = false;
		let (follower, _following, _) = node("follower", &[addr], false);
		let following = follower.chain().unwrap();
		assert!(wait_long(|| height(&follower) == height(&miner)));
		// The first block's reward, spent: given to the follower.
		let given = chain::subsidy(1);
		let outputs = vec![Output {
			key: [3; 32],
			amount: given - LEFT,
			memo: [4; MEMO],
		}];
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), 0)], &outputs);
		let spend = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		};
		assert_eq!(give(&follower, &spend), Ok(id));
		// It comes to the miner's pool.
		assert!(wait_long(|| chained(&mining).pool.get(&id).is_some()));
		let told = fs::read_to_string(dir.join("miner").join("main.log")).unwrap();
		let taken = format!(
			"] Transaction {} taken from 127.0.0.1:",
			display::hex(&id[..8])
		);
		assert!(
			wait_long(|| fs::read_to_string(dir.join("miner").join("main.log"))
				.unwrap()
				.contains(&taken)),
			"{}",
			told
		);
		// And is mined, and the follower has the block.
		let before = height(&miner);
		mine_to(&mining, before + 1);
		assert!(wait_long(|| height(&follower) == before + 1));
		let block = block_at(&follower, before + 1).unwrap();
		let body = chained(&following).chain.body(&block).unwrap();
		assert!(begins(&body, &spend, 1), "{:?}", body);
		assert!(wait_long(|| chained(&following).pool.is_empty()));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_pool_kept() {
		// The pool is written to its file every so often, when it is other
		// than it was: and a node that starts with that file has what the
		// pool held, as it came. (Written here at the next look, as the time
		// is made to have gone by.)
		let dir = fresh("server_pool_kept");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let mut config = local();
		config.no_mine = false;
		config.mine_to = Some(key.hash());
		let mut server = Server::new(config.clone(), dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let shared = server.chain().unwrap();
		assert!(wait_long(|| height(&server) >= 2));
		mining(&server, false);
		let given = chain::subsidy(1);
		let outputs = vec![Output {
			key: [3; 32],
			amount: given - LEFT,
			memo: [4; MEMO],
		}];
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), 0)], &outputs);
		let spend = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		};
		assert_eq!(give(&server, &spend), Ok(id));
		let arrived = chained(&shared).pool.all()[0].arrived;
		chained(&shared).pool_kept.0 = 0;
		let file = dir.join(super::POOL_FILE);
		let kept = || fs::read(&file).is_ok_and(|bytes| bytes == chained(&shared).pool.kept());
		assert!(wait_long(kept));
		// A node of a copy of the store, and of the pool's file.
		let other = dir.join("other");
		fs::create_dir_all(&other).unwrap();
		assert!(wait_long(|| copied(&server, &other).is_some()));
		fs::copy(&file, other.join(super::POOL_FILE)).unwrap();
		let mut again = Server::new(local(), other.clone(), other.clone());
		again.network = Some(network);
		let opened = again.open().unwrap();
		let _again = again.run(opened).unwrap();
		let pool = chained(&again.chain().unwrap()).pool.all();
		let had: Vec<(Digest, u64)> = pool.iter().map(|entry| (entry.id, entry.arrived)).collect();
		assert_eq!(had, [(id, arrived)]);
		let log = fs::read_to_string(other.join("main.log")).unwrap();
		assert!(
			log.contains("] The pool has 1 transaction kept from the last run"),
			"{}",
			log
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_pays() {
		// A transaction that is put in the node's directory for them is
		// taken into the pool, and is in the next block that the node
		// mines: which pays out what the transaction leaves.
		let dir = fresh("server_chain_pays");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let mut config = local();
		config.no_mine = false;
		config.mine_to = Some(key.hash());
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let shared = server.chain().unwrap();
		assert!(wait_long(|| height(&server) >= 2));
		chained(&shared).mining = false;
		// What the first block paid the miner: spent, with a little
		// left for whoever mines it.
		let given = chain::subsidy(1);
		let record = chained(&shared).chain.outputs().record(0).unwrap();
		assert_eq!((record.amount, record.made), (given, 1));
		let outputs = vec![Output {
			key: [3; 32],
			amount: given - LEFT,
			memo: [4; MEMO],
		}];
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), 0)], &outputs);
		let spend = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		};
		// Given to the node: and the same transaction again.
		assert_eq!(give(&server, &spend), Ok(id));
		assert_eq!(chained(&shared).pool.len(), 1);
		assert_eq!(give(&server, &spend), Err(Unwanted::Known));
		let log = || fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(wait_long(
			|| log().contains("not taken: it is in the pool already")
		));
		let told = log();
		let taken = format!(
			"] Transaction {} taken: spends 1, makes 1, leaves 1,000,000",
			display::hex(&id[..8])
		);
		assert!(told.contains(&taken), "{}", told);
		// The next block has it, and pays the miner what a block is
		// given and the five besides.
		let before = height(&server);
		mine_to(&shared, before + 1);
		let guard = chained(&shared);
		let block = guard.chain.at(before + 1).unwrap();
		let body = guard.chain.body(&block).unwrap();
		assert!(begins(&body, &spend, 1), "{:?}", body);
		let reward = body.made[spend.outputs.len()].amount;
		assert_eq!(reward, chain::subsidy(before + 1) + LEFT);
		assert!(guard.chain.outputs().record(0).is_none());
		drop(guard);
		// And the pool has it no longer, once the node has gone
		// through it.
		assert!(wait_long(|| chained(&shared).pool.is_empty()));
		let line = format!("] Mined block {}: ", before + 1);
		let told = log();
		let mined = told.lines().find(|told| told.contains(&line)).unwrap();
		assert!(
			mined.contains(", 1 transactions, pays 15,000,001,000,000 at position "),
			"{}",
			mined
		);
		let _ = fs::remove_dir_all(&dir);
	}

	/// What a prompt writes, kept for a test to read.
	#[derive(Clone, Default)]
	pub(super) struct Written(Arc<Mutex<Vec<u8>>>);

	impl Write for Written {
		fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
			self.0.lock().unwrap().extend(bytes);
			Ok(bytes.len())
		}

		fn flush(&mut self) -> io::Result<()> {
			Ok(())
		}
	}

	impl Written {
		fn text(&self) -> String {
			String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
		}
	}

	#[test]
	fn server_prompt() {
		// The node's prompt: what is typed is done, and said. Told to
		// stop, the node puts in its store what waits to be put
		// there, and stops with no error: a node that starts from that
		// store is where this one was.
		let dir = fresh("server_prompt");
		let network = network(time::now() / 1000);
		let mut config = local();
		config.no_mine = false;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let (stopped, _peers) = server.run(opened).unwrap();
		assert!(wait_long(|| height(&server) >= 3));
		// A prompt whose reader has gone away ends, and the node runs
		// on.
		let written = Written::default();
		server
			.prompt(
				|console, output| {
					console::prompt(console, io::Cursor::new("mine\n"), output, false)
				},
				written.clone(),
			)
			.unwrap();
		let closed = [
			console::GREETING,
			console::PROMPT,
			"The node mines.\n",
			console::PROMPT,
			console::CLOSED,
		];
		assert!(
			wait_long(|| written.text() == closed.concat()),
			"{}",
			written.text()
		);
		assert!(!server.quit.load(Ordering::Relaxed));
		assert!(stopped.try_recv().is_err());
		// One that is told to stop.
		let written = Written::default();
		let typed = "mine off\nstatus\nquit\nmine on\n";
		server
			.prompt(
				move |console, output| {
					console::prompt(console, io::Cursor::new(typed), output, false)
				},
				written.clone(),
			)
			.unwrap();
		let ended = stopped.recv_timeout(2 * PATIENCE);
		assert!(
			matches!(ended, Ok(Ok(()))),
			"{:?}",
			ended.map(|ended| ended.is_ok())
		);
		assert!(server.quit.load(Ordering::Relaxed));
		let told = written.text();
		assert!(told.starts_with(console::GREETING), "{}", told);
		assert!(told.contains("The node does not mine.\n"), "{}", told);
		assert!(told.contains("Chain:   height "), "{}", told);
		assert!(told.contains("Mining:  off\n") && !told.contains("The node mines."));
		assert!(!chained(&server.chain().unwrap()).mining);
		// What the chain was, the store has: the thread that writes
		// wrote what waited, before it stopped.
		let at = height(&server);
		let best = block_at(&server, at);
		let copy = dir.join("copy");
		copied(&server, &copy).unwrap();
		let (store, kept) = opened_copy(&copy, &network).unwrap();
		let loaded = chain::load(&store, kept.state(), network, None).unwrap();
		assert_eq!(
			(loaded.chain.height(), Some(loaded.chain.best())),
			(at, best)
		);
		assert_eq!(loaded.state, Some(at));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_wallet() {
		// A node with a wallet: what it mines pays the wallet, each
		// block another of its keys; the wallet follows the chain,
		// and pays from what it has; and it is kept in its file.
		let dir = fresh("server_wallet");
		let network = network(time::now() / 1000);
		let mut config = local();
		(config.no_mine, config.no_wallet) = (false, false);
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let shared = server.chain().unwrap();
		let console = server.console().unwrap();
		let wallet = console.wallet.clone().unwrap();
		let said = |line: &str| match console.run(line) {
			console::Reply::Said(said) => said,
			other => panic!("{:?}", other),
		};
		assert!(wait_long(|| height(&server) >= 3));
		assert_eq!(said("mine off"), "The node does not mine.\n");
		// The wallet has come to where the chain is.
		let followed = || purse(&wallet).at().map(|at| at.0) == Some(height(&server));
		assert!(wait_long(followed));
		let mined = height(&server);
		let all: u64 = (1..=mined).map(chain::subsidy).sum();
		let balance = purse(&wallet).balance();
		assert_eq!((balance.spendable, balance.outputs), (all, mined as usize));
		// Each block paid another key, made for it alone: and each
		// output is where the wallet says.
		let owned: Vec<(u64, crate::wallet::Owned)> = (purse(&wallet).outputs())
			.map(|(position, owned)| (position, *owned))
			.collect();
		for (at, (position, owned)) in owned.iter().enumerate() {
			assert_eq!((*position, owned.made), (at as u64, at as u32 + 1));
			assert!(chained(&shared).chain.outputs().record(*position).is_some());
		}
		let keys: std::collections::HashSet<u32> =
			owned.iter().map(|(_, owned)| owned.key).collect();
		assert_eq!(keys.len(), owned.len());
		assert!(said("status").contains("Mining:  off\n"));
		assert!(said("status").contains(&format!("in {} outputs\n", mined)));
		// A payment, with something left for whoever mines it: which
		// is this node, so that it comes back.
		let made = purse(&wallet).pay(&[0xab; 32], 5 * COIN / 2, Fee::Total(COIN / 2));
		let submit = console.submit.clone().unwrap();
		assert!(submit(made.unwrap()).is_ok());
		assert_eq!(chained(&shared).pool.len(), 1);
		assert_eq!(said("mine on"), "The node mines.\n");
		assert!(wait_long(|| chained(&shared).pool.is_empty()));
		assert_eq!(said("mine off"), "The node does not mine.\n");
		assert!(wait_long(followed));
		let now = height(&server);
		let all: u64 = (1..=now).map(chain::subsidy).sum();
		assert_eq!(purse(&wallet).balance().spendable, all - 5 * COIN / 2);
		assert_eq!(purse(&wallet).balance().locked, 0);
		let paid = commitment(&[0xab; 32], 5 * COIN / 2);
		let records = chained(&shared).chain.outputs().records();
		assert!(records.iter().any(|(_, record)| record.commitment == paid));
		// The store has it, all of it as it is: and is the node's alone
		// while it runs. The log tells of what it sent.
		let path = dir.join(super::WALLET_FILE);
		assert!(wait_long(|| purse(&wallet).kept()));
		let opened = Wallet::open(&path).err().map(|err| err.code());
		assert_eq!(opened, Some(Code::StoreLocked));
		let log = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(
			log.contains("taken: spends 1, makes 2, leaves 5,000,000,000"),
			"{}",
			log
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_policies() {
		// An output under a policy through a node: a transaction that
		// pays to the policy's root is mined, and then one that spends
		// what it made by showing a leaf of the policy. The node takes
		// each, mines it with its own after it, and tells of it.
		let dir = fresh("server_chain_policies");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let mut config = local();
		config.no_mine = false;
		config.mine_to = Some(key.hash());
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		server.proofs = Some(Stamped::new(true));
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let shared = server.chain().unwrap();
		assert!(wait_long(|| height(&server) >= 2));
		chained(&shared).mining = false;
		let mined = |transaction: &Transaction| {
			assert_eq!(give(&server, transaction), Ok(transaction.id()));
			assert_eq!(chained(&shared).pool.len(), 1);
			let before = height(&server);
			mine_to(&shared, before + 1);
			assert!(wait_long(|| chained(&shared).pool.is_empty()));
		};
		// The policy: the key signs, and the output is a block old.
		let policy = Policy(vec![vec![
			Condition::Signed {
				by: 1,
				keys: vec![key.hash()],
			},
			Condition::Older(1),
		]]);
		let given = chain::subsidy(1);
		let under = Output {
			key: policy.root(),
			amount: given - LEFT,
			memo: [4; MEMO],
		};
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), 0)], &[under]);
		let pays = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			outputs: vec![under],
			..Transaction::default()
		};
		mined(&pays);
		// Where the output lies: it is paid to the policy's root, as
		// any output is paid to a key.
		let paid_to = commitment(&policy.root(), given - LEFT);
		let records = chained(&shared).chain.outputs().records();
		let found = records
			.iter()
			.find(|(_, record)| record.commitment == paid_to);
		let position = found.map(|(position, _)| *position).unwrap();
		let mut spends = Transaction {
			outputs: vec![Output {
				key: [3; 32],
				amount: given - 2 * LEFT,
				memo: [5; MEMO],
			}],
			policies: vec![Spend::of(&policy, 0, given - LEFT, position).unwrap()],
			..Transaction::default()
		};
		let signer = Some((key, secret.sign(1, &spends.id())));
		spends.policies[0].shown = vec![Shown::Signers(vec![signer]), Shown::Nothing];
		mined(&spends);
		let guard = chained(&shared);
		assert!(guard.chain.outputs().record(position).is_none());
		let made = commitment(&[3; 32], given - 2 * LEFT);
		let records = guard.chain.outputs().records();
		assert!(records.iter().any(|(_, record)| record.commitment == made));
		// The block that spends it has it, before the miner's own.
		// (It may not be the last: the miner may have made another
		// before it was told to stop.)
		let chain = &guard.chain;
		let body = |height: u32| chain.at(height).and_then(|id| chain.body(&id));
		let spent = |height: &u32| body(*height).is_some_and(|body| body.spent.contains(&position));
		let at = (1..=chain.height())
			.find(spent)
			.expect("the block that spends it");
		let body = body(at).unwrap();
		assert!(begins(&body, &spends, 1), "{:?}", body);
		drop(guard);
		let log = || fs::read_to_string(dir.join("main.log")).unwrap();
		let taken = format!(
			"] Transaction {} taken: spends 1 (1 under policies), makes 1, leaves 1,000,000",
			display::hex(&spends.id()[..8])
		);
		assert!(wait_long(|| log().contains(&taken)), "{}", log());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_leaves() {
		// A miner puts no more of its pool in a block than leaves the
		// block's proof of as many leaves as the node is told, at the
		// most: which whoever makes the proofs is asked. What is left
		// is in the block after.
		let dir = fresh("server_chain_leaves");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let mut config = local();
		config.no_mine = false;
		config.mine_to = Some(key.hash());
		config.max_block_leaves = 3;
		let proofs = Stamped::new(true);
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		server.proofs = Some(proofs.clone());
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let shared = server.chain().unwrap();
		assert!(wait_long(|| height(&server) >= 3));
		chained(&shared).mining = false;
		// With nothing in the pool, nothing is asked that tells
		// anything: and whoever proves had said nothing so far.
		assert!(
			proofs
				.asked
				.lock()
				.unwrap()
				.iter()
				.all(|asked| asked.0 == 0)
		);
		// Two transactions, each of which spends what a block paid the
		// miner: and whoever proves says that a block is to have one.
		let spend = |position: u64| {
			let given = chain::subsidy(position as u32 + 1);
			let outputs = vec![Output {
				key: [3; 32],
				amount: given - LEFT,
				memo: [position as u8; MEMO],
			}];
			let id = Transaction::id_of(&[(commitment(&key.hash(), given), position)], &outputs);
			Transaction {
				inputs: vec![Input {
					key,
					amount: given,
					position,
					signature: secret.sign(position as u32, &id),
				}],
				outputs,
				operations: Vec::new(),
				..Transaction::default()
			}
		};
		let spends = [spend(0), spend(1)];
		for (at, spend) in spends.iter().enumerate() {
			assert_eq!(give(&server, spend), Ok(spend.id()));
			assert_eq!(chained(&shared).pool.len(), at + 1);
		}
		proofs.room.store(1, Ordering::Relaxed);
		proofs.asked.lock().unwrap().clear();
		let before = height(&server);
		mine_to(&shared, before + 2);
		// It was asked of both, with the transaction that pays the
		// miner after them, for the leaves that the node was told.
		let asked = proofs.asked.lock().unwrap().clone();
		assert_eq!(asked[0], (2, true, 3), "{:?}", asked);
		// The first block after has the one, and the next the other:
		// each with the transaction that pays out what it leaves.
		let guard = chained(&shared);
		for (at, spend) in spends.iter().enumerate() {
			let block = guard.chain.at(before + 1 + at as u32).unwrap();
			let body = guard.chain.body(&block).unwrap();
			assert!(begins(&body, spend, 1), "block {}: {:?}", at, body);
			let given = chain::subsidy(before + 1 + at as u32) + LEFT;
			assert_eq!(body.made[spend.outputs.len()].amount, given);
		}
		drop(guard);
		assert!(wait_long(|| chained(&shared).pool.is_empty()));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_filled() {
		// What a block of this miner's has: the pool's transactions,
		// those with operations on names last, and its own, which
		// sweeps the commitments to names that are past their time
		// where the proof is of the same leaves for it.
		let began = time::now() / 1000 - 600 * 400;
		let stamped = Stamped::new(true);
		let mut chain = Chain::new(network(began)).proven_by(stamped.clone());
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let to = key.hash();
		let grow = |chain: &mut Chain, body: Vec<Transaction>| {
			let time = began + 600 * u64::from(chain.height() + 1);
			let mut block = chain.build(body, time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain
				.take_header(&block.header, time::now() / 1000)
				.unwrap();
			let before = *chain.header(&block.header.before).unwrap();
			let (outputs, names) = (chain.outputs(), chain.names());
			let proof = stamped.make(outputs, names, &before, &block.body, None);
			assert_eq!(chain.take_block(&id, block.body, proof.unwrap()), Ok(true));
			chain.changes();
		};
		let commit = |salt: u8| Op::Commit {
			commit: [salt; 32],
			memo: [0; MEMO],
		};
		// Two commitments, in the first two blocks: each after the
		// output of its block, so at the positions 1 and 3.
		for height in 1..=2 {
			let paid = Output {
				key: to,
				amount: chain::subsidy(height),
				memo: [0; MEMO],
			};
			let made = Transaction {
				inputs: Vec::new(),
				outputs: vec![paid],
				operations: vec![commit(height as u8)],
				..Transaction::default()
			};
			grow(&mut chain, vec![made]);
		}
		// A transaction that spends what the block of the height
		// `spent` paid, which is at `position`, makes nothing, and
		// has `operations`.
		let spending = |spent: u32, position: u64, operations: Vec<Op>| {
			let amount = chain::subsidy(spent);
			let named = [(commitment(&to, amount), position)];
			let id = Transaction::id_with(&named, &[], &operations);
			Transaction {
				inputs: vec![Input {
					key,
					amount,
					position,
					signature: secret.sign(spent, &id),
				}],
				outputs: Vec::new(),
				operations,
				..Transaction::default()
			}
		};
		let swept = |body: &[Transaction]| -> Vec<u64> {
			let sweep = |operation: &Op| match operation {
				Op::Sweep { position } => Some(*position),
				_ => None,
			};
			let last = body.last().unwrap();
			assert!(last.inputs.is_empty() && last.outputs[0].key == to);
			last.operations.iter().filter_map(sweep).collect()
		};
		// Until neither is past its time, nothing is swept: though a
		// block has an operation on names.
		while chain.height() < 288 {
			let (body, _) = filled(&chain.tip(), Vec::new(), (to, [0; MEMO]), 4);
			assert_eq!((body.len(), swept(&body)), (1, Vec::new()));
			grow(&mut chain, body);
		}
		let named = spending(3, 4, vec![commit(3)]);
		let (body, _) = filled(&chain.tip(), vec![named.clone()], (to, [0; MEMO]), 4);
		assert_eq!((body.len(), swept(&body)), (2, Vec::new()));
		let (body, _) = filled(&chain.tip(), Vec::new(), (to, [0; MEMO]), 4);
		grow(&mut chain, body);
		// The block of the height 290 may sweep the first. A block
		// that is one leaf without it does not: it would be two.
		assert_eq!(chain.height(), 289);
		let next = chain.outputs().next();
		let (body, pays) = filled(&chain.tip(), Vec::new(), (to, [0; MEMO]), 4);
		assert_eq!((body.len(), swept(&body)), (1, Vec::new()));
		assert_eq!(pays, (chain::subsidy(290), next));
		// A block that has an operation on names is two leaves, and
		// is the same two with the sweep: so it has it. What the
		// miner is paid lies after the commitment that the block
		// makes.
		let (body, pays) = filled(&chain.tip(), vec![named.clone()], (to, [0; MEMO]), 4);
		assert_eq!((body[0].clone(), swept(&body)), (named, vec![1]));
		assert_eq!(pays, (chain::subsidy(290) + chain::subsidy(3), next + 1));
		grow(&mut chain, body);
		assert!(chain.outputs().record(1).is_none());
		assert_eq!(
			chain.outputs().record(pays.1).map(|paid| paid.amount),
			Some(pays.0)
		);
		// Of the pool's transactions, those with operations on names
		// are last: and the one that is swept now is the second.
		let (first, second) = (spending(4, 5, vec![commit(4)]), spending(5, 6, Vec::new()));
		let pooled = vec![first.clone(), second.clone()];
		let (body, _) = filled(&chain.tip(), pooled, (to, [0; MEMO]), 4);
		assert_eq!(body[..2], [second.clone(), first]);
		assert_eq!(swept(&body), [3]);
		assert!(chain.build(body, time::now() / 1000, [0; 32]).is_ok());
		// One that a transaction of the pool sweeps is not swept by
		// the miner too.
		let sweeper = spending(4, 5, vec![Op::Sweep { position: 3 }]);
		let (body, _) = filled(
			&chain.tip(),
			vec![second, sweeper.clone()],
			(to, [0; MEMO]),
			4,
		);
		assert_eq!((body[1].clone(), swept(&body)), (sweeper, Vec::new()));
		assert!(chain.build(body, time::now() / 1000, [0; 32]).is_ok());
		// Nor one that a transaction of the pool takes out as an input.
		let taker = Transaction {
			inputs: vec![Input {
				key,
				amount: 0,
				position: 3,
				signature: secret.sign(9, &[0; 32]),
			}],
			..Transaction::default()
		};
		let pooled = vec![taker, spending(4, 5, vec![commit(4)])];
		let (body, _) = filled(&chain.tip(), pooled.clone(), (to, [0; MEMO]), 4);
		assert_eq!(swept(&body), Vec::<u64>::new());
		let (body, _) = filled(&chain.tip(), pooled[1..].to_vec(), (to, [0; MEMO]), 4);
		assert_eq!(swept(&body), [3]);
		// No more of the pool's than whoever proves says there is
		// room for.
		stamped.room.store(1, Ordering::Relaxed);
		let pooled = vec![spending(5, 6, Vec::new()), spending(6, 7, Vec::new())];
		let (body, _) = filled(&chain.tip(), pooled.clone(), (to, [0; MEMO]), 4);
		assert_eq!((body.len(), &body[0]), (2, &pooled[0]));
		// One that there is no room for after the first is passed over,
		// and those after it are in the block still.
		stamped.room.store(0, Ordering::Relaxed);
		stamped.wide.store(2, Ordering::Relaxed);
		let paid = Output {
			key: to,
			amount: 1,
			memo: [0; MEMO],
		};
		let wide = Transaction {
			outputs: vec![paid; 3],
			..Transaction::default()
		};
		let (first, last) = (spending(5, 6, Vec::new()), spending(6, 7, Vec::new()));
		let pooled = vec![first.clone(), wide.clone(), last.clone()];
		let (body, _) = filled(&chain.tip(), pooled, (to, [0; MEMO]), 4);
		assert_eq!(body[..2], [first.clone(), last.clone()]);
		assert_eq!(body.len(), 3);
		// However many there are, past each of them: so that those that
		// there is room for only first do not have the block cut short.
		let mut pooled = vec![first.clone()];
		pooled.extend(std::iter::repeat_n(wide.clone(), 5));
		pooled.push(last.clone());
		let (body, _) = filled(&chain.tip(), pooled, (to, [0; MEMO]), 4);
		assert_eq!(body[..2], [first, last]);
		assert_eq!(body.len(), 3);
		// As first, it is in a block alone.
		let (body, _) = filled(&chain.tip(), vec![wide.clone()], (to, [0; MEMO]), 4);
		assert_eq!(body[0], wide);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_filled_is_proven_within_a_block_time() {
		// One transaction of no more bytes than a node passes on, of
		// inputs under a policy that no key signs for: each is few bytes
		// and weighs as one input, and a part of a proof holds eight of
		// them at the most. It pays most of its pool, so it is the first
		// of the miner's block. The block that a miner told to prove four
		// leaves makes of that pool is to be one that it proves in the
		// time that a block is waited for, at half a minute a leaf: and
		// not hours of proving, which the miner then waits out while the
		// chain goes on without it. Whoever proves is asked as the node's
		// own prover is, of the chain's sizes of leaf.
		let began = time::now() / 1000 - 600 * 400;
		let work = network(began).work;
		let names = vec![[[0; 32]; 3]; crate::leaf::SIZES.len()];
		let prover = Arc::new(crate::chained::Prover::kept(&work, &names).unwrap());
		let mut chain = Chain::new(network(began));
		let to = Secret::new(&[5; 32], PLAIN).public().hash();
		// The first block makes the outputs under the policy, which
		// anyone may pay to: at the positions from nothing on.
		let open = Policy(vec![vec![Condition::After(0)]]);
		let (count, amount) = (1691u64, chain::subsidy(1) / 2000);
		let under = Output {
			key: open.root(),
			amount,
			memo: [0; MEMO],
		};
		let rest = Output {
			key: to,
			amount: chain::subsidy(1) - count * amount,
			memo: [0; MEMO],
		};
		let mut outputs = vec![under; count as usize];
		outputs.push(rest);
		let made = Transaction {
			outputs,
			..Transaction::default()
		};
		let mut block = chain.build(vec![made], began + 600, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain
			.take_header(&block.header, time::now() / 1000)
			.unwrap();
		assert_eq!(chain.take_body(&id, block.body), Ok(true));
		let chain = chain.proven_by(prover.clone());
		// The transaction that spends them all, and makes nothing.
		let spend = |position: u64| {
			let mut spend = Spend::of(&open, 0, amount, position).unwrap();
			spend.shown = vec![Shown::Nothing];
			spend
		};
		let giant = Transaction {
			policies: (0..count).map(spend).collect(),
			..Transaction::default()
		};
		assert!(crate::pool::size_of(&giant) <= crate::config::DEFAULT_MAX_TX_SIZE);
		let mut pool = Pool::new();
		let state = (chain.outputs(), chain.names());
		assert_eq!(pool.take(giant.clone(), state, 2, 0), Ok(giant.id()));
		// The block of the miner as it is by default: of the pool, as far
		// as its leaves have room, and of what whoever proves says.
		let leaves = crate::config::DEFAULT_MAX_BLOCK_LEAVES;
		let inputs = super::INPUTS_A_LEAF * leaves;
		let chosen = pool.chosen(inputs, body::MOST - super::REWARD_ROOM);
		let tip = chain.tip();
		let (body, _) = filled(&tip, chosen, (to, [0; MEMO]), leaves);
		let planned = prover.plan(tip.outputs(), tip.names(), tip.last(), &body);
		let planned = planned.expect("a block that holds has leaves").len();
		let within = (crate::pool::TARGET_BLOCK / 30) as usize;
		assert!(
			planned <= within,
			"a miner told to prove {} leaves has a block of {} leaves, of one transaction that \
			 nodes pass on: at half a minute a leaf, {} minutes of proving, where a block is \
			 waited for {} minutes",
			leaves,
			planned,
			planned / 2,
			crate::pool::TARGET_BLOCK / 60
		);
	}

	#[test]
	fn server_filled_of_a_pool_that_holds_a_key_of_no_levels_is_laid_out() {
		// A key of no levels: one one-time key, whose hash is the key's
		// own root. Anyone can make one, have an output paid to it, and
		// send what spends it, which leaves more than anything else of
		// the pool and so is the first that a miner has. Should a pool
		// take it, the miner that fills its block of that pool is to go
		// on: and it is not enough that its thread does not stop. What
		// it fills is to be a block that whoever proves can lay out,
		// with the pool's other transactions in it. Else the miner
		// makes block after block that is never proven, each with that
		// transaction first, for as long as the pool has it: and
		// nothing of the pool is mined. Whoever proves is asked as the
		// node's own prover is.
		let began = time::now() / 1000 - 600 * 400;
		let work = network(began).work;
		let names = vec![[[0; 32]; 3]; crate::leaf::SIZES.len()];
		let prover = Arc::new(crate::chained::Prover::kept(&work, &names).unwrap());
		let mut chain = Chain::new(network(began));
		let secret = Secret::new(&[5; 32], PLAIN);
		let (key, to) = (secret.public(), secret.public().hash());
		let bare = Public {
			root: secret.sign(0, &[0; 32]).one_time(&key.seed, &[0; 32]),
			seed: key.seed,
			height: 0,
		};
		// The first block pays that key, at the position nothing, and
		// a key of four levels after it.
		let half = chain::subsidy(1) / 2;
		let paid = |key: Digest, amount: u64| Output {
			key,
			amount,
			memo: [0; MEMO],
		};
		let made = Transaction {
			outputs: vec![paid(bare.hash(), half), paid(to, half)],
			..Transaction::default()
		};
		let mut block = chain.build(vec![made], began + 600, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain
			.take_header(&block.header, time::now() / 1000)
			.unwrap();
		assert_eq!(chain.take_body(&id, block.body), Ok(true));
		let chain = chain.proven_by(prover.clone());
		// What spends the first, and leaves all of it: signed by the
		// one-time key, with nothing beside the way. And what spends
		// the other, as anyone's payment does, and leaves less.
		let spending = |key: Public, position: u64, leaf: u32, outputs: Vec<Output>| {
			let id = Transaction::id_of(&[(commitment(&key.hash(), half), position)], &outputs);
			let mut signature = secret.sign(leaf, &id);
			signature.beside.truncate(key.height);
			Transaction {
				inputs: vec![Input {
					key,
					amount: half,
					position,
					signature,
				}],
				outputs,
				..Transaction::default()
			}
		};
		let stuck = spending(bare, 0, 0, Vec::new());
		let honest = spending(key, 1, 1, vec![paid(to, half - half / 4)]);
		// As it comes from a peer: read, and taken by the pool.
		// Refused there, it comes to no miner, and all is well.
		let mut pool = Pool::new();
		let state = (chain.outputs(), chain.names());
		let read = body::decode(&body::encode(std::slice::from_ref(&stuck)));
		let read = read.and_then(|mut all| all.pop());
		if !read.is_some_and(|read| pool.take(read, state, 2, 0).is_ok()) {
			return;
		}
		assert_eq!(pool.take(honest.clone(), state, 2, 0), Ok(honest.id()));
		// The block of the miner as it is by default, of that pool.
		let leaves = crate::config::DEFAULT_MAX_BLOCK_LEAVES;
		let inputs = super::INPUTS_A_LEAF * leaves;
		let chosen = pool.chosen(inputs, body::MOST - super::REWARD_ROOM);
		let tip = chain.tip();
		let filling = || filled(&tip, chosen, (to, [0; MEMO]), leaves).0;
		let body = std::panic::catch_unwind(std::panic::AssertUnwindSafe(filling));
		let Ok(body) = body else {
			panic!(
				"a key of no levels was read and taken by the pool, and stopped the miner as it \
				 filled its block"
			);
		};
		let planned = prover.plan(tip.outputs(), tip.names(), tip.last(), &body);
		assert!(
			planned.is_some(),
			"the miner's block of a pool that holds a key of no levels is one that no proof can \
			 be laid out for: it is never proven, and is made again of the same pool"
		);
		assert!(
			body.contains(&honest),
			"the miner's block has not the payment that the pool held beside a key of no levels"
		);
	}

	/// Whoever proves with fewer sizes of leaf than a chain has: none of
	/// its parts has room for a signature. What it says of a block is what
	/// the node's own prover says of one ([`crate::chained::Prover`]), by
	/// those sizes: and it makes a proof of a block that has leaves of
	/// them, and of no other.
	struct Narrow {
		circuits: crate::leaf::Circuits,
		sizes: Vec<crate::leaf::Size>,
	}

	impl Narrow {
		fn new(work: &Params) -> Arc<Self> {
			let unsigned = |size: &&crate::leaf::Size| size.rooted || size.chains == 0;
			Arc::new(Self {
				circuits: crate::leaf::Circuits::new(work),
				sizes: crate::leaf::SIZES
					.iter()
					.filter(unsigned)
					.copied()
					.collect(),
			})
		}
	}

	impl Proofs for Narrow {
		fn make(
			&self,
			outputs: &Outputs,
			names: &Names,
			before: &Header,
			body: &[Transaction],
			_: Option<&[u8]>,
		) -> Option<Vec<u8>> {
			self.plan(outputs, names, before, body).map(|_| vec![1])
		}

		fn check(&self, _: &Outputs, _: &Header, _: &Header, _: &Body, proof: &[u8]) -> bool {
			proof == [1]
		}

		fn room(
			&self,
			outputs: &Outputs,
			names: &Names,
			before: &Header,
			pooled: &[Transaction],
			last: Option<&Transaction>,
			most: usize,
		) -> Option<usize> {
			let chain = (outputs, names, before);
			crate::leaf::room(&self.circuits, &self.sizes, chain, pooled, last, most).ok()
		}

		fn plan(
			&self,
			outputs: &Outputs,
			names: &Names,
			before: &Header,
			body: &[Transaction],
		) -> Option<Vec<usize>> {
			let chain = (outputs, names, before);
			crate::leaf::planned(&self.circuits, &self.sizes, chain, body).ok()
		}
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_filled_passes_over_what_no_leaf_holds() {
		// A block of this miner's is to be one that whoever proves has
		// leaves for: or it is mined, cannot be proven, and is made again
		// of the same pool, for as long as the pool holds what there was
		// no leaf for, and nothing else of the pool is in a block the
		// while. Here whoever proves has no part with room for a
		// signature, so that an input under a policy that a key signs for
		// lies in no leaf of its: in a transaction that holds by every
		// rule. With that in what the pool gives, first (as what pays most
		// is) or after another, the miner's block is to have leaves, and
		// to be of the other: what has no leaf is passed over, and keeps
		// nobody else's out.
		let began = time::now() / 1000 - 600 * 400;
		let narrow = Narrow::new(&network(began).work);
		let mut chain = Chain::new(network(began));
		let secret = Secret::new(&[5; 32], PLAIN);
		let (key, to) = (secret.public(), secret.public().hash());
		// The first block makes an output under a policy that the key
		// signs for, and one that is paid to the key.
		let signed = Policy(vec![vec![Condition::Signed {
			by: 1,
			keys: vec![to],
		}]]);
		let half = chain::subsidy(1) / 2;
		let amounts = [half, chain::subsidy(1) - half];
		let paid = |key: Digest, amount: u64| Output {
			key,
			amount,
			memo: [0; MEMO],
		};
		let made = Transaction {
			outputs: vec![paid(signed.root(), amounts[0]), paid(to, amounts[1])],
			..Transaction::default()
		};
		let mut block = chain.build(vec![made], began + 600, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain
			.take_header(&block.header, time::now() / 1000)
			.unwrap();
		assert_eq!(chain.take_body(&id, block.body), Ok(true));
		let chain = chain.proven_by(narrow.clone());
		// A transaction that spends each, and makes nothing: so each pays
		// all that it spends.
		let mut unfit = Transaction {
			policies: vec![Spend::of(&signed, 0, amounts[0], 0).unwrap()],
			..Transaction::default()
		};
		let signer = Some((key, secret.sign(0, &unfit.id())));
		unfit.policies[0].shown = vec![Shown::Signers(vec![signer])];
		let named = [(commitment(&to, amounts[1]), 1)];
		let fit = Transaction {
			inputs: vec![Input {
				key,
				amount: amounts[1],
				position: 1,
				signature: secret.sign(1, &Transaction::id_of(&named, &[])),
			}],
			..Transaction::default()
		};
		// Each is such as a pool takes. The block of the one, with what
		// pays the miner, has leaves; and that of the other has none, of
		// these sizes, though it has of a chain's own.
		let tip = chain.tip();
		let state = (tip.outputs(), tip.names());
		let pays = |fees: u64| Transaction {
			outputs: vec![paid(to, chain::subsidy(2) + fees)],
			..Transaction::default()
		};
		let planned = |sizes: &[crate::leaf::Size], body: &[Transaction]| {
			let chain = (state.0, state.1, tip.last());
			crate::leaf::planned(&narrow.circuits, sizes, chain, body)
		};
		for transaction in [&unfit, &fit] {
			assert!(crate::pool::holds(transaction, state, 2).is_ok());
		}
		assert!(planned(&narrow.sizes, &[fit.clone(), pays(amounts[1])]).is_ok());
		let with = [unfit.clone(), pays(amounts[0])];
		assert_eq!(
			planned(&narrow.sizes, &with),
			Err(crate::leaf::Unfit::TooLarge)
		);
		assert!(planned(&crate::leaf::SIZES, &with).is_ok());
		// What the miner makes of the two, in either order.
		let made = |pooled: Vec<Transaction>| {
			let (body, _) = filled(&tip, pooled, (to, [0; MEMO]), 4);
			let leaves = narrow.plan(state.0, state.1, tip.last(), &body);
			(leaves.is_some(), body.contains(&fit))
		};
		let first = made(vec![unfit.clone(), fit.clone()]);
		let after = made(vec![fit.clone(), unfit.clone()]);
		assert!(
			first == (true, true) && after == (true, true),
			"a miner's block has a transaction that whoever proves has no leaf for: the block is \
			 mined, has no proof, and is made again of the same pool. Whether the block has \
			 leaves, and the pool's other transaction, with that one first: {:?}, and with it \
			 after the other: {:?}",
			first,
			after
		);
	}

	#[test]
	fn server_miner_makes_a_block_though_a_commitment_is_spent_under_a_policy() {
		// A commitment to a name is any bytes: here those of a payment
		// of a great amount under a policy that anyone spends by. A block
		// has it, for what a commit costs; and then a transaction is sent
		// that spends its output as that amount, under the policy. No key
		// signs for it, it says that it leaves more than any other, and
		// no block has it: the output is one of no amount. The miner's
		// round is gone through as the miner goes through it: what the
		// pool gives, its own transaction after that, and the block; and
		// where no block is made of them, the pool gone through, and the
		// same again. That is to come to a block. Else every miner that
		// hears of the transaction makes none for as long as its pool
		// holds it, and whoever sent it has it held anew in another form
		// for nothing more.
		let began = time::now() / 1000 - 600 * 400;
		let stamped = Stamped::new(true);
		let mut chain = Chain::new(network(began)).proven_by(stamped.clone());
		let to = Secret::new(&[5; 32], PLAIN).public().hash();
		let open = Policy(vec![vec![Condition::After(0)]]);
		let amount = 1000 * chain::subsidy(1);
		// The first block: what it is given paid out, and the commitment
		// after that, at the position 1.
		let paid = Output {
			key: to,
			amount: chain::subsidy(1),
			memo: [0; MEMO],
		};
		let made = Transaction {
			outputs: vec![paid],
			operations: vec![Op::Commit {
				commit: commitment(&open.root(), amount),
				memo: [0; MEMO],
			}],
			..Transaction::default()
		};
		let mut block = chain.build(vec![made], began + 600, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain
			.take_header(&block.header, time::now() / 1000)
			.unwrap();
		let before = *chain.header(&block.header.before).unwrap();
		let (outputs, names) = (chain.outputs(), chain.names());
		let proof = stamped.make(outputs, names, &before, &block.body, None);
		assert_eq!(chain.take_block(&id, block.body, proof.unwrap()), Ok(true));
		chain.changes();
		let committed = chain.outputs().record(1);
		assert_eq!(committed.map(|record| record.amount), Some(0));
		// The transaction that spends it as the amount, and makes
		// nothing: given to the pool, which takes it or does not.
		let mut spend = Spend::of(&open, 0, amount, 1).unwrap();
		spend.shown = vec![Shown::Nothing];
		let spent = Transaction {
			policies: vec![spend],
			..Transaction::default()
		};
		let mut pool = Pool::new();
		let height = chain.height() + 1;
		let _ = pool.take(spent, (chain.outputs(), chain.names()), height, 0);
		// The miner's round: whether a block is made of what the pool
		// gives.
		let tip = chain.tip();
		let leaves = crate::config::DEFAULT_MAX_BLOCK_LEAVES;
		let round = |pool: &Pool| {
			let inputs = super::INPUTS_A_LEAF * leaves;
			let chosen = pool.chosen(inputs, body::MOST - super::REWARD_ROOM);
			let (body, _) = filled(&tip, chosen, (to, [0; MEMO]), leaves);
			tip.build_signed(body, began + 1200, [0; 32]).is_ok()
		};
		if !round(&pool) {
			pool.settle((chain.outputs(), chain.names()), height);
		}
		assert!(
			round(&pool),
			"the pool holds {} that no block has, and gives it to its miner again once it has \
			 been gone through: the miner makes no block",
			pool.len()
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_filled_has_what_waits_beside_one_that_is_more_than_it_proves() {
		// The same transaction, of inputs under a policy that no key signs
		// for, and of more leaves than a miner proves in the time that a
		// block is waited for: it pays most of its pool. Beside it waits a
		// payment of one input, which pays less for its weight. A miner
		// that has no room for the first is to pass it over, and no more
		// than it: its block is to have the payment. Were the first only
		// left out of the block once the pool had chosen it, alone, as one
		// that fills a block, the block would be empty: and so would
		// every block be for as long as it pays most, which costs its
		// sender nothing, since no block has it.
		let began = time::now() / 1000 - 600 * 400;
		let work = network(began).work;
		let names = vec![[[0; 32]; 3]; crate::leaf::SIZES.len()];
		let prover = Arc::new(crate::chained::Prover::kept(&work, &names).unwrap());
		let mut chain = Chain::new(network(began));
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let to = key.hash();
		// The first block makes the outputs under the policy, at the
		// positions from nothing on, and one after them that the key of
		// the payment has.
		let open = Policy(vec![vec![Condition::After(0)]]);
		let (count, amount) = (1691u64, chain::subsidy(1) / 2000);
		let under = Output {
			key: open.root(),
			amount,
			memo: [0; MEMO],
		};
		let rest = Output {
			key: to,
			amount: chain::subsidy(1) - count * amount,
			memo: [0; MEMO],
		};
		let mut outputs = vec![under; count as usize];
		outputs.push(rest);
		let made = Transaction {
			outputs,
			..Transaction::default()
		};
		let mut block = chain.build(vec![made], began + 600, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain
			.take_header(&block.header, time::now() / 1000)
			.unwrap();
		assert_eq!(chain.take_body(&id, block.body), Ok(true));
		let chain = chain.proven_by(prover.clone());
		let spend = |position: u64| {
			let mut spend = Spend::of(&open, 0, amount, position).unwrap();
			spend.shown = vec![Shown::Nothing];
			spend
		};
		let giant = Transaction {
			policies: (0..count).map(spend).collect(),
			..Transaction::default()
		};
		// The payment: of one input and one output, and it leaves more
		// than the pool asks of it. (Less for its weight than the other,
		// which leaves all that it spends.)
		let paid = vec![Output {
			key: [3; 32],
			amount: rest.amount - LEFT,
			memo: [0; MEMO],
		}];
		let id = Transaction::id_of(&[(commitment(&to, rest.amount), count)], &paid);
		let payment = Transaction {
			inputs: vec![Input {
				key,
				amount: rest.amount,
				position: count,
				signature: secret.sign(0, &id),
			}],
			outputs: paid,
			..Transaction::default()
		};
		assert!(amount > LEFT);
		let mut pool = Pool::new();
		let state = (chain.outputs(), chain.names());
		assert_eq!(pool.take(payment.clone(), state, 2, 0), Ok(payment.id()));
		assert_eq!(pool.take(giant.clone(), state, 2, 10), Ok(giant.id()));
		// The block of the miner as it is by default.
		let leaves = crate::config::DEFAULT_MAX_BLOCK_LEAVES;
		let inputs = super::INPUTS_A_LEAF * leaves;
		let chosen = pool.chosen(inputs, body::MOST - super::REWARD_ROOM);
		let tip = chain.tip();
		let (body, _) = filled(&tip, chosen, (to, [0; MEMO]), leaves);
		let planned = prover.plan(tip.outputs(), tip.names(), tip.last(), &body);
		let planned = planned.expect("a block that holds has leaves").len();
		assert!(
			body.contains(&payment),
			"a miner told to prove {} leaves has a block of {} leaves, {} the one transaction \
			 that pays most: and the payment that waits beside it in the pool, which a block of \
			 few leaves holds, is not in the block",
			leaves,
			planned,
			if body.contains(&giant) {
				"with"
			} else {
				"without"
			}
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_filled_of_no_more_leaves_than_told_whatever_is_first() {
		// One transaction of no more bytes than a node passes on, with no
		// input under a policy: one input by a key, and as many outputs as
		// its bytes hold. The pool counts it as one input, so that it is
		// not more than the pool takes a block to have room for: it is had
		// beside others, wherever it comes by what it pays. It pays most,
		// so it is the first: and whoever proves counts the first though
		// it is of more leaves than the miner was told. A miner is told how
		// many leaves it proves by whoever runs it, who knows what the
		// machine does in the time that a block is waited for: its block is
		// of no more, whatever is first in it.
		let began = time::now() / 1000 - 600 * 400;
		let work = network(began).work;
		let names = vec![[[0; 32]; 3]; crate::leaf::SIZES.len()];
		let prover = Arc::new(crate::chained::Prover::kept(&work, &names).unwrap());
		let mut chain = Chain::new(network(began));
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let to = key.hash();
		// The first block pays the key what a block is given.
		let given = chain::subsidy(1);
		let made = Transaction {
			outputs: vec![Output {
				key: to,
				amount: given,
				memo: [0; MEMO],
			}],
			..Transaction::default()
		};
		let mut block = chain.build(vec![made], began + 600, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain
			.take_header(&block.header, time::now() / 1000)
			.unwrap();
		assert_eq!(chain.take_body(&id, block.body), Ok(true));
		let chain = chain.proven_by(prover.clone());
		// The transaction that spends it, into so many outputs: and
		// leaves a fifth of it, which is far more than the pool asks.
		let count = 4200u64;
		let paid = Output {
			key: [3; 32],
			amount: given / 5 * 4 / count,
			memo: [0; MEMO],
		};
		let paid = vec![paid; count as usize];
		let id = Transaction::id_of(&[(commitment(&to, given), 0)], &paid);
		let broad = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			outputs: paid,
			..Transaction::default()
		};
		assert!(crate::pool::size_of(&broad) <= crate::config::DEFAULT_MAX_TX_SIZE);
		let mut pool = Pool::new();
		let state = (chain.outputs(), chain.names());
		assert_eq!(pool.take(broad.clone(), state, 2, 0), Ok(broad.id()));
		// The block of the miner as it is by default.
		let leaves = crate::config::DEFAULT_MAX_BLOCK_LEAVES;
		let inputs = super::INPUTS_A_LEAF * leaves;
		let chosen = pool.chosen(inputs, body::MOST - super::REWARD_ROOM);
		let tip = chain.tip();
		let (body, _) = filled(&tip, chosen, (to, [0; MEMO]), leaves);
		let planned = prover.plan(tip.outputs(), tip.names(), tip.last(), &body);
		let planned = planned.expect("a block that holds has leaves").len();
		assert!(
			planned <= leaves,
			"a miner told to prove {} leaves has a block of {} leaves: of one transaction of one \
			 input, which its pool takes a block to have room for beside {} more",
			leaves,
			planned,
			inputs - 1
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_filled_of_sweeps_is_proven_within_a_block_time() {
		// Commitments to names that were not revealed in their time,
		// one of each block for a while: anyone may make them, and a
		// miner sweeps none where its block would be of a leaf more
		// for it, so in a quiet time they are left. Then one
		// transaction of one input sweeps them all: anyone may. It is
		// a few bytes for each, and its pool counts it as one input,
		// since a sweep is none: but a part of a proof holds sixteen
		// sweeps. It pays most, so it is the first of the miner's
		// block: which is to be one that the miner proves in the time
		// that a block is waited for, as with the inputs under
		// policies.
		let commits = 352u32;
		let began = time::now() / 1000 - 600 * 700;
		let work = network(began).work;
		let names = vec![[[0; 32]; 3]; crate::leaf::SIZES.len()];
		let prover = Arc::new(crate::chained::Prover::kept(&work, &names).unwrap());
		let mut chain = Chain::new(network(began));
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let to = key.hash();
		let grow = |chain: &mut Chain, operations: Vec<Op>| {
			let height = chain.height() + 1;
			let made = Transaction {
				outputs: vec![Output {
					key: to,
					amount: chain::subsidy(height),
					memo: [0; MEMO],
				}],
				operations,
				..Transaction::default()
			};
			let time = began + 600 * u64::from(height);
			let mut block = chain.build(vec![made], time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain
				.take_header(&block.header, time::now() / 1000)
				.unwrap();
			assert_eq!(chain.take_body(&id, block.body), Ok(true));
			chain.changes();
		};
		// Each of the first blocks makes its output and, after it, a
		// commitment: at the positions 1, 3, 5, and so on. Then blocks
		// with none, until the last of them is past its time.
		for height in 1..=commits {
			let mut commit = [0; 32];
			commit[..4].copy_from_slice(&height.to_le_bytes());
			let commit = Op::Commit {
				commit,
				memo: [0; MEMO],
			};
			grow(&mut chain, vec![commit]);
		}
		while chain.height() < commits + crate::name::REVEAL_UNTIL + 1 {
			grow(&mut chain, Vec::new());
		}
		let chain = chain.proven_by(prover.clone());
		// The transaction that sweeps them all: it spends what the first
		// block paid, and makes nothing.
		let given = chain::subsidy(1);
		let operations: Vec<Op> = (0..u64::from(commits))
			.map(|at| Op::Sweep {
				position: 2 * at + 1,
			})
			.collect();
		let id = Transaction::id_with(&[(commitment(&to, given), 0)], &[], &operations);
		let sweeper = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			operations,
			..Transaction::default()
		};
		assert!(crate::pool::size_of(&sweeper) <= crate::config::DEFAULT_MAX_TX_SIZE);
		let mut pool = Pool::new();
		let state = (chain.outputs(), chain.names());
		let next = chain.height() + 1;
		assert_eq!(pool.take(sweeper.clone(), state, next, 0), Ok(sweeper.id()));
		// The block of the miner as it is by default.
		let leaves = crate::config::DEFAULT_MAX_BLOCK_LEAVES;
		let inputs = super::INPUTS_A_LEAF * leaves;
		let chosen = pool.chosen(inputs, body::MOST - super::REWARD_ROOM);
		let tip = chain.tip();
		let (body, _) = filled(&tip, chosen, (to, [0; MEMO]), leaves);
		let planned = prover.plan(tip.outputs(), tip.names(), tip.last(), &body);
		let planned = planned.expect("a block that holds has leaves").len();
		let within = (crate::pool::TARGET_BLOCK / 30) as usize;
		assert!(
			planned <= within,
			"a miner told to prove {} leaves has a block of {} leaves, of one transaction of one \
			 input and {} bytes that sweeps {} commitments: at half a minute a leaf, {} minutes \
			 of proving, where a block is waited for {} minutes",
			leaves,
			planned,
			crate::pool::size_of(&sweeper),
			commits,
			planned / 2,
			crate::pool::TARGET_BLOCK / 60
		);
	}

	/// Proofs that are waited for: made and checked as [`Stamped`] makes
	/// and checks them, but one that is begun while it holds is not done
	/// until it holds no more. Each that was begun is noted, by the
	/// height of its block.
	struct Waited {
		stamped: Arc<Stamped>,
		holds: AtomicBool,
		begun: Mutex<Vec<u32>>,
	}

	impl Proofs for Waited {
		fn make(
			&self,
			outputs: &Outputs,
			names: &Names,
			before: &Header,
			body: &[Transaction],
			was: Option<&[u8]>,
		) -> Option<Vec<u8>> {
			self.begun.lock().unwrap().push(before.height + 1);
			while self.holds.load(Ordering::Relaxed) {
				sleep(Duration::from_millis(5));
			}
			self.stamped.make(outputs, names, before, body, was)
		}

		fn check(
			&self,
			outputs: &Outputs,
			before: &Header,
			header: &Header,
			body: &Body,
			proof: &[u8],
		) -> bool {
			self.stamped.check(outputs, before, header, body, proof)
		}
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_miner_goes_on_when_a_block_came_while_its_own_was_proven() {
		// A miner has its block proven while it searches, and a proof
		// takes half a minute a leaf: minutes, for a block as it is by
		// default, and as long as its leaves are many. When another block
		// comes at the height of its own, the proof that is being made is
		// of a block that the chain will not have. The miner is to go on
		// to a block after the one that came: and not wait out that proof
		// first, with nothing of its own searched for the while. Whoever
		// proves here holds each proof that is begun: the proof of the
		// block after is to be begun while the first is held still.
		let dir = fresh("server_miner_goes_on_when_a_block_came_while_its_own_was_proven");
		let network = network(time::now() / 1000);
		let proofs = Arc::new(Waited {
			stamped: Stamped::new(true),
			holds: AtomicBool::new(false),
			begun: Mutex::new(Vec::new()),
		});
		let mut config = local();
		config.no_mine = false;
		config.mine_to = Some([5; 32]);
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		server.proofs = Some(proofs.clone());
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let shared = server.chain().unwrap();
		// A few blocks, with nothing held: and the miner at rest.
		assert!(wait_long(|| height(&server) >= 2));
		chained(&shared).mining = false;
		assert!(
			wait_long(|| chained(&shared).idle),
			"the miner did not stop"
		);
		let before = height(&server);
		// It mines again, and the proof of its next block is begun, and
		// held: the chain has not that block.
		proofs.begun.lock().unwrap().clear();
		proofs.holds.store(true, Ordering::Relaxed);
		{
			let mut guard = chained(&shared);
			(guard.mining, guard.mine_until) = (true, None);
		}
		let begun = |height: u32| proofs.begun.lock().unwrap().contains(&height);
		assert!(wait_long(|| begun(before + 1)));
		// Another block of that height comes, from elsewhere, with its
		// proof: the chain is at it.
		{
			let mut guard = chained(&shared);
			let chain = &mut guard.chain;
			assert_eq!(chain.height(), before);
			let time = time::now() / 1000;
			let reward = Transaction {
				outputs: vec![Output {
					key: [1; 32],
					amount: chain::subsidy(before + 1),
					memo: [0; MEMO],
				}],
				..Transaction::default()
			};
			let mut block = chain.build(vec![reward], time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let last = *chain.header(&block.header.before).unwrap();
			let (outputs, names) = (chain.outputs(), chain.names());
			let proof = (proofs.stamped).make(outputs, names, &last, &block.body, None);
			let id = chain.take_header(&block.header, time).unwrap();
			assert_eq!(chain.take_block(&id, block.body, proof.unwrap()), Ok(true));
			assert_eq!((chain.height(), chain.best()), (before + 1, id));
		}
		// The miner goes on to the block after it: which is seen by its
		// proof being begun. (Waited for, a while: it never is, where the
		// miner waits for the proof that is held.)
		let deadline = Instant::now() + Duration::from_secs(10);
		while !begun(before + 2) && Instant::now() < deadline {
			sleep(Duration::from_millis(10));
		}
		let went_on = begun(before + 2);
		// (What is held is let go, whatever came of it: so that no thread
		// is left waiting.)
		chained(&shared).mining = false;
		proofs.holds.store(false, Ordering::Relaxed);
		assert!(
			went_on,
			"a block came at the height {} while the miner's own block of that height was being \
			 proven, and the miner began no block after it: it waits for the proof of a block \
			 that the chain will not have, for as long as that takes",
			before + 1
		);
		let _ = fs::remove_dir_all(&dir);
	}

	/// Whoever proves, for a test of what a miner's block has by the
	/// leaves of its proof, in which blocks come with no proof made: it
	/// says of a block's room and of its leaves what the chain's own
	/// prover says, and takes whatever it is given for a proof.
	struct Planned(Arc<crate::chained::Prover>);

	impl Proofs for Planned {
		fn make(
			&self,
			_: &Outputs,
			_: &Names,
			_: &Header,
			_: &[Transaction],
			_: Option<&[u8]>,
		) -> Option<Vec<u8>> {
			Some(vec![1])
		}

		fn room(
			&self,
			outputs: &Outputs,
			names: &Names,
			before: &Header,
			pooled: &[Transaction],
			last: Option<&Transaction>,
			most: usize,
		) -> Option<usize> {
			self.0.room(outputs, names, before, pooled, last, most)
		}

		fn plan(
			&self,
			outputs: &Outputs,
			names: &Names,
			before: &Header,
			body: &[Transaction],
		) -> Option<Vec<usize>> {
			self.0.plan(outputs, names, before, body)
		}

		fn check(&self, _: &Outputs, _: &Header, _: &Header, _: &Body, _: &[u8]) -> bool {
			true
		}
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_filled_has_a_reveal_whose_copy_is_of_too_many_outputs_for_its_leaves() {
		// A copy of a reveal need not be of many inputs for a miner that
		// is as the node is by default to pass it over. This one spends one
		// coin and makes two thousand outputs to the copier's own key: it
		// is about half of the bytes that a node passes on, and pays the
		// increment more for its weight than the maker's, so it takes the
		// maker's place in the pool. The pool counts its one input, and
		// gives it for the block beside the copier's small one, which pays
		// more and is first: and the miner, asking whoever proves, passes
		// it over, as the proof would be of more leaves than the four that
		// it is told to have. So each block has the small one and never
		// the copy; and the maker's own, which is a leaf's worth with all
		// the rest, is kept aside for as long as the copy holds the name.
		// It is the miner that passes this copy over, after the pool chose
		// it: so what the pool does for a copy of more inputs than a block
		// has room for does nothing here. A block of such a miner should
		// have the reveal, by the maker's or however else, while the copy
		// waits.
		let began = time::now() / 1000 - 600 * 400;
		let work = network(began).work;
		let names = vec![[[0; 32]; 3]; crate::leaf::SIZES.len()];
		let prover = Arc::new(crate::chained::Prover::kept(&work, &names).unwrap());
		let planned = Arc::new(Planned(prover.clone()));
		let mut chain = Chain::new(network(began)).proven_by(planned.clone());
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let to = key.hash();
		let paid = |amount: u64| Output {
			key: to,
			amount,
			memo: [0; MEMO],
		};
		let grow = |chain: &mut Chain, body: Vec<Transaction>| {
			let time = began + 600 * u64::from(chain.height() + 1);
			let mut block = chain.build(body, time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain
				.take_header(&block.header, time::now() / 1000)
				.unwrap();
			let before = *chain.header(&block.header.before).unwrap();
			let (outputs, names) = (chain.outputs(), chain.names());
			let proof = planned.make(outputs, names, &before, &block.body, None);
			assert_eq!(chain.take_block(&id, block.body, proof.unwrap()), Ok(true));
			chain.changes();
		};
		// The first block makes five coins, at the positions from nothing
		// on, and the rest of what it is given. The second commits to the
		// name: its commitment lies after the six and its own output, at
		// the position 7.
		let mut coins = vec![paid(COIN); 5];
		coins.push(paid(chain::subsidy(1) - 5 * COIN));
		let made = Transaction {
			outputs: coins,
			..Transaction::default()
		};
		grow(&mut chain, vec![made]);
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: [1; 32],
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let committed = Transaction {
			outputs: vec![paid(chain::subsidy(2))],
			operations: vec![Op::Commit {
				commit: alice.commit(&[1; 32]),
				memo: [1; 20],
			}],
			..Transaction::default()
		};
		grow(&mut chain, vec![committed]);
		let leaves = crate::config::DEFAULT_MAX_BLOCK_LEAVES;
		while chain.height() < 1 + REVEAL_FROM {
			let (body, _) = filled(&chain.tip(), Vec::new(), (to, [0; MEMO]), leaves);
			grow(&mut chain, body);
		}
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 7,
		};
		// A transaction that spends the coin at `position`, makes `outputs`
		// and has `operations`.
		let spending = |position: u64, outputs: Vec<Output>, operations: Vec<Op>| {
			let named = [(commitment(&to, COIN), position)];
			let id = Transaction::id_with(&named, &outputs, &operations);
			Transaction {
				inputs: vec![Input {
					key,
					amount: COIN,
					position,
					signature: secret.sign(position as u32, &id),
				}],
				outputs,
				operations,
				..Transaction::default()
			}
		};
		let per = crate::pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// The maker's: an input, an output and the reveal, 8 units, at the
		// floor.
		let makers = spending(0, vec![paid(COIN - 8 * per)], vec![reveal.clone()]);
		let state = (chain.outputs(), chain.names());
		let height = chain.height() + 1;
		assert_eq!(pool.take(makers.clone(), state, height, 0), Ok(makers.id()));
		// The copy: an input, two thousand outputs and the reveal, 6,005
		// units, at twice the floor. (Taken or not: what is asked is only
		// that a block has the reveal.)
		let weight = 1 + 3 * 2000 + 4;
		let mut outputs = vec![paid(10 * crate::pool::DUST); 1999];
		outputs.push(paid(
			COIN - 1999 * 10 * crate::pool::DUST - 2 * per * weight,
		));
		let copied = spending(1, outputs, vec![reveal.clone()]);
		assert!(crate::pool::size_of(&copied) <= crate::config::DEFAULT_MAX_TX_SIZE);
		let _ = pool.take(copied.clone(), state, height, 0);
		let mut had = false;
		for block in 0..3u64 {
			// The copier's small one, at three times the floor.
			let small = spending(2 + block, vec![paid(COIN - 3 * per * 4)], Vec::new());
			let state = (chain.outputs(), chain.names());
			let height = chain.height() + 1;
			assert_eq!(pool.take(small.clone(), state, height, 0), Ok(small.id()));
			// (The copy beside the small one is more leaves than this
			// miner is to prove: so it is the miner's to pass over.)
			let tip = chain.tip();
			if block == 0 {
				let last = Transaction {
					outputs: vec![paid(chain::subsidy(height) + small.fee() + copied.fee())],
					..Transaction::default()
				};
				let with = [small.clone(), copied.clone(), last];
				let with = prover.plan(tip.outputs(), tip.names(), tip.last(), &with);
				assert!(with.expect("a block that holds has leaves").len() > leaves);
			}
			// The block of the miner as it is by default: of the pool, as
			// far as its leaves have room, and of what whoever proves says.
			let inputs = super::INPUTS_A_LEAF * leaves;
			let chosen = pool.chosen(inputs, body::MOST - super::REWARD_ROOM);
			let (body, _) = filled(&tip, chosen, (to, [0; MEMO]), leaves);
			assert!(body.contains(&small));
			if body.iter().any(|one| one.operations.contains(&reveal)) {
				had = true;
				break;
			}
			let spent = body.iter().map(|one| one.inputs.len()).sum();
			grow(&mut chain, body);
			pool.block_came(spent);
			pool.settle((chain.outputs(), chain.names()), chain.height() + 1);
		}
		assert!(
			had,
			"no block of a miner told to prove {} leaves had the reveal in three: the copy, of one \
			 input and two thousand outputs, is more leaves than that beside another, and keeps \
			 the maker's out",
			leaves
		);
	}

	/// Six blocks of the miner as it is by default, each of what the pool
	/// chooses for it and as [`filled`] makes it, when block after block a
	/// sender gives one of `inputs` inputs and `outputs` outputs that pays
	/// a unit over the floor, and the oldest of the pool is a payment of
	/// one input at the floor: which of the blocks had the oldest, if one
	/// did; and for how many of those before it the pool chose the oldest,
	/// and the block that was made of that left it out. Whoever proves is
	/// asked as the node's own prover is, of the chain's sizes of leaf.
	fn oldest_beside_firsts(inputs: u64, outputs: u64) -> (Option<u64>, usize) {
		let began = time::now() / 1000 - 600 * 400;
		let work = network(began).work;
		let names = vec![[[0; 32]; 3]; crate::leaf::SIZES.len()];
		let prover = Arc::new(crate::chained::Prover::kept(&work, &names).unwrap());
		let mut chain = Chain::new(network(began));
		let secret = Secret::new(&[5; 32], PLAIN);
		let (key, to) = (secret.public(), secret.public().hash());
		// The first block makes what they spend: at the positions from
		// nothing on.
		let blocks = 6;
		let (count, amount) = (1 + blocks * inputs, chain::subsidy(1) / 2000);
		let paid = |amount: u64| Output {
			key: to,
			amount,
			memo: [0; MEMO],
		};
		let mut made = vec![paid(amount); count as usize];
		made.push(paid(chain::subsidy(1) - count * amount));
		let made = Transaction {
			outputs: made,
			..Transaction::default()
		};
		let mut block = chain.build(vec![made], began + 600, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain
			.take_header(&block.header, time::now() / 1000)
			.unwrap();
		assert_eq!(chain.take_body(&id, block.body), Ok(true));
		let chain = chain.proven_by(prover.clone());
		// One that spends those at `spent`, makes `outputs` outputs of what
		// is left, and leaves `per` a unit of its weight.
		let spending = |spent: std::ops::Range<u64>, outputs: u64, per: u64| {
			let named: Vec<(Digest, u64)> = (spent.clone())
				.map(|position| (commitment(&to, amount), position))
				.collect();
			let weight = crate::pool::Weights::DEFAULT.of(named.len(), outputs as usize);
			let left = named.len() as u64 * amount - per * weight;
			let mut made = vec![paid(left / outputs); outputs as usize];
			made[0].amount += left % outputs;
			let id = Transaction::id_of(&named, &made);
			let signature = secret.sign(spent.start as u32 % 16, &id);
			let input = |position: u64| Input {
				key,
				amount,
				position,
				signature: signature.clone(),
			};
			Transaction {
				inputs: spent.map(input).collect(),
				outputs: made,
				..Transaction::default()
			}
		};
		let leaves = crate::config::DEFAULT_MAX_BLOCK_LEAVES;
		let room = super::INPUTS_A_LEAF * leaves;
		let per = crate::pool::MIN_FEE_PER_UNIT;
		let tip = chain.tip();
		let state = (chain.outputs(), chain.names());
		let mut pool = Pool::new();
		let old = spending(0..1, 1, per);
		pool.take(old.clone(), state, 2, 0).unwrap();
		let mut chose = 0;
		for block in 0..blocks {
			let from = 1 + block * inputs;
			let first = spending(from..from + inputs, outputs, per + 1);
			// (Nodes pass it on; and by itself it is of no more leaves than
			// this miner is told to prove.)
			assert!(crate::pool::size_of(&first) <= crate::config::DEFAULT_MAX_TX_SIZE);
			if block == 0 {
				let (alone, _) = filled(&tip, vec![first.clone()], (to, [0; MEMO]), leaves);
				let planned = prover.plan(tip.outputs(), tip.names(), tip.last(), &alone);
				assert!(planned.is_some_and(|planned| planned.len() <= leaves));
			}
			pool.take(first, state, 2, 10 + block).unwrap();
			let chosen = pool.chosen(room, body::MOST - super::REWARD_ROOM);
			let pooled = chosen.contains(&old);
			let (body, _) = filled(&tip, chosen, (to, [0; MEMO]), leaves);
			if body.contains(&old) {
				return (Some(block), chose);
			}
			chose += usize::from(pooled);
			// (The block is made: what it has is gone from the pool.)
			for transaction in &body {
				pool.remove(&transaction.id());
			}
		}
		(None, chose)
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_filled_has_oldest_beside_firsts_that_fill_the_leaves_with_outputs() {
		// A sender gives, block after block, one that pays a unit over
		// the floor: of fewer inputs than a block of this miner has room
		// for, by the reserve's share (fifty-four of sixty), and of as
		// many outputs as fill what is left of the last leaf of the
		// block's proof. The pool gives the reserve its share beside such
		// a first, as that goes by inputs, and chooses the oldest; and
		// the block that is made of what the pool chose leaves the oldest
		// out, the first being kept whatever it leaves, and the proof
		// having no leaf left. So the oldest, which the reserve is for
		// whatever it pays, would wait for as long as the sender keeps
		// on: at 147 units of weight a block, where a block of ordinary
		// payments is 240. It is in a block of this miner within the hour
		// all the same.
		let (had, chose) = oldest_beside_firsts(54, 31);
		assert!(
			had.is_some(),
			"a sender had six blocks of this miner, for a unit over the floor each, with one of 54 \
			 inputs and 31 outputs: the pool chose the oldest, at the floor, for {} of them, and \
			 no block that was made had it, the leaves of its proof being full of the first",
			chose
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_filled_has_oldest_beside_firsts_of_a_block_s_inputs() {
		// The same, when the sender's are each of as many inputs as a
		// block of this miner has room for, and of one output: the leaves
		// of the block's proof are full of the first, and one more input
		// is one more leaf. So it is not enough that the pool choose the
		// oldest beside such a first, as its reserve is said to be besides
		// the first: the block that is made of that passes over all but
		// the first, for the leaves that the miner is told. Whichever of
		// the two leaves it out, the oldest is in a block of this miner
		// within the hour.
		let (had, chose) = oldest_beside_firsts(60, 1);
		assert!(
			had.is_some(),
			"a sender had six blocks of this miner, for a unit over the floor each, with one of \
			 as many inputs as its block has room for: the oldest, at the floor, was in none of \
			 them (the pool chose it for {}, and the block that was made of that had it not)",
			chose
		);
	}

	#[test]
	fn server_points_placed() {
		// A wallet is reached at relays chosen by their places in the
		// file: a node that does not know where one of them is chooses
		// the same others as one that does, and not that one.
		let at = |n: u8| Some(SocketAddr::from(([10, 0, 0, n], 3737)));
		let all: Vec<(Digest, Option<SocketAddr>)> = (1..=12u8).map(|n| ([n; 32], at(n))).collect();
		for n in 0..40u8 {
			let id = [n; 32];
			let known = points_of(&all, &id, 100);
			let mut short = all.clone();
			let unknown = known[0].0[0] as usize - 1;
			short[unknown].1 = None;
			assert_eq!(points_of(&short, &id, 100), known[1..], "{n}");
		}
		// A name is looked up again: in a minute, where it could not be;
		// in ten, where it was.
		let now = 1_000_000;
		assert!(resolve_due(None, now));
		assert!(!resolve_due(Some(&(None, now - 59_999)), now));
		assert!(resolve_due(Some(&(None, now - 60_000)), now));
		assert!(!resolve_due(Some(&(at(1), now - 60_000)), now));
		assert!(resolve_due(Some(&(at(1), now - 600_000)), now));
	}

	#[test]
	fn server_served() {
		// What was last asked for in parts is kept, what was asked for
		// last first: so many things, and so many bytes, at the most.
		let served = Served::default();
		let (a, b) = ([1; 32], [2; 32]);
		served.put(a, vec![1; 10], served.forgotten());
		served.put(b, vec![2; 10], served.forgotten());
		assert_eq!(served.get(&a).map(|(_, bytes)| bytes.len()), Some(10));
		let id = |n: usize| {
			let mut id = [9; 32];
			id[..8].copy_from_slice(&(n as u64).to_le_bytes());
			id
		};
		for n in 3..(2 + super::OTHERS_MOST) {
			served.put(id(n), vec![0; 1], served.forgotten());
		}
		assert!(served.get(&a).is_some() && served.get(&b).is_none());
		served.put(b, vec![2; SERVED_BYTES - 5], served.forgotten());
		served.put(a, vec![1; 10], served.forgotten());
		assert!(served.get(&a).is_some() && served.get(&b).is_none());
		assert!(served.get(&id(3)).is_none());
		// A block that did not hold is forgotten: and nothing else.
		served.forget(&a);
		assert!(served.get(&a).is_none());
		served.put(a, vec![1; 10], served.forgotten());
		served.put(b, vec![2; 10], served.forgotten());
		served.forget(&a);
		assert!(served.get(&a).is_none() && served.get(&b).is_some());
		// And what was read before something was forgotten is not kept,
		// being perhaps what was: though it is given as it is, once.
		let before = served.forgotten();
		served.forget(&[9; 32]);
		let (_, given) = served.put(a, vec![1; 10], before);
		assert!(given.len() == 10 && served.get(&a).is_none());
		served.put(a, vec![1; 10], served.forgotten());
		assert!(served.get(&a).is_some());
		// A host that had much read for it of late has no more read, on
		// any port, until it is made up for: and other hosts have.
		let at = |host: u8, port: u16| SocketAddr::from(([10, 0, 0, host], port));
		assert!(served.may_read(&at(1, 1), 0));
		served.read(&at(1, 1), READ_BURST as usize, 0);
		assert!(!served.may_read(&at(1, 1), 0));
		assert!(!served.may_read(&at(1, 2), 0));
		assert!(served.may_read(&at(2, 1), 0));
		assert!(served.may_read(&at(1, 1), 1000));
		// A state as it was after a block is made for one host at a time
		// in a while: so many in all. One that could not be made is not
		// counted.
		let mut waiting = Waiting::default();
		assert!(waiting.may_make(&at(1, 1), false));
		assert!(!waiting.may_make(&at(1, 2), false));
		for host in 2..=sync::VIEWS as u8 {
			assert!(waiting.may_make(&at(host, 1), false));
		}
		assert!(!waiting.may_make(&at(9, 1), false));
		waiting.not_made(&at(2, 1), false);
		assert!(waiting.may_make(&at(9, 1), false));
		assert!(!waiting.may_make(&at(2, 1), false));
	}

	/// A thread of a node that listens, as the node makes one, whose
	/// chain has a block after the first: the directory of its logs, the
	/// thread, and that block. It logs each datagram, where `debug`.
	fn listening(test: &str, debug: bool) -> (PathBuf, Listener, chain::Block) {
		let dir = fresh(test);
		let began = time::now() / 1000;
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		server.network = Some(network(began));
		let mut opened = server.open().unwrap();
		let block = grown(&mut opened.chain, began);
		let shared = Arc::new(Mutex::new(Chained {
			chain: opened.chain,
			sync: Sync::new(),
			pool: Pool::new(),
			mining: false,
			idle: true,
			aux: crate::auxiliary::Aux::new(crate::auxiliary::NONE),
			consensus: crate::consensus::Consensus::new(Vec::new()),
			relay: None,
			online: None,
			seeds: Vec::new(),
			routed: crate::routed::Routed::new(0),
			relay_key: None,
			handshakes: None,
			aside: Vec::new(),
			asked: std::collections::VecDeque::new(),
			asked_most: crate::server::ASKED_A_MINUTE,
			asked_again: std::collections::HashMap::new(),
			untold: crate::server::Untold::default(),
			invoice_for: crate::wallet::DEFAULT_INVOICE_FOR,
			auto_receive: true,
			resolved: std::collections::HashMap::new(),
			onion: Default::default(),
			publishing: std::collections::HashMap::new(),
			max_names: crate::subname::DEFAULT_MAX_NAMES,
			naming: std::collections::HashMap::new(),
			pool_file: None,
			pool_kept: (0, (0, 0, 0)),
			told: (0, [0; 32]),
			mine_until: None,
		}));
		let (updates, _) = updates(100);
		let (requests, _) = request::channel(100);
		let listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: Some(shared),
			debug,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::default(),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		(dir, listener, block)
	}

	#[test]
	fn server_parts_paced() {
		// A block that is not kept already is read for a peer that asks
		// for parts of it only where its host has not had too much read
		// for it of late, and where there is room for what it asks to be
		// sent: else it is not read at all, and the peer asks again.
		use crate::serve::{self, Serve};
		let (dir, mut listener, block) = listening("server_parts_paced", false);
		let shared = listener.chain.clone().unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = sender.local_addr().unwrap();
		let reachable = [(from, [5; 16])];
		let id = block.header.id();
		let asked = |listener: &mut Listener| {
			let mut request = Request::new(0, from, 0);
			let runs = [(0, 1)];
			listener.parts(&shared, &reachable, from, (&id, 1, &runs), &mut request);
			request.sent[0].kind
		};
		// Of a host that had much read for it of late: nothing.
		listener
			.served
			.read(&from, 4 * READ_BURST as usize, time::now());
		assert_eq!(asked(&mut listener), None);
		assert!(listener.served.get(&id).is_none(), "read too often");
		// The same host, that had nothing read for it: the block is read,
		// and the part sent.
		listener.served = Arc::default();
		assert_eq!(asked(&mut listener), Some("PART"));
		assert!(listener.served.get(&id).is_some());
		// Where what waits to be sent leaves no room for what it asks:
		// nothing is read either.
		listener.served = Arc::default();
		let mut serve = Serve::new(serve::DEFAULT_RATE, (1, 1), 1);
		assert!(serve.offer(from, 9, vec![0; 10]));
		assert!(!serve.takes(&from, 1));
		let serve = Mutex::new(serve);
		listener.serving = Some(Arc::new(super::Serving { serve }));
		assert_eq!(asked(&mut listener), None);
		assert!(listener.served.get(&id).is_none(), "read with no room");
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_headers_not_read_with_no_room() {
		// A peer asks for headers, which are read with the chain held:
		// where what waits to be sent to its host leaves no room for
		// them, they are not read at all, and the chain is not taken for
		// them. Here the chain is held by another thread the while: a
		// node that took it would wait for it.
		use crate::serve::{self, Serve};
		let (dir, mut listener, _) = listening("server_headers_not_read_with_no_room", false);
		let shared = listener.chain.clone().unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.set_read_timeout(Some(PATIENCE)).unwrap();
		let from = sender.local_addr().unwrap();
		let Message::Hello { cookie, .. } = listener.peers.hello(&from, time::now()) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [9; 32],
			echo: cookie,
			cookie: [5; 16],
		};
		listener.take(&mut Request::new(0, from, 0), &ack.encode());
		assert_eq!(listener.peers.len(), 1);
		let mut ours = None;
		for _ in 0..2 {
			let mut datagram = [0u8; 1500];
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			if let Ok(Message::GetPeers { cookie, .. }) = Message::decode(&datagram[..len]) {
				ours = Some(cookie);
			}
		}
		let ours = ours.expect("a GET_PEERS");
		let mut serve = Serve::new(serve::DEFAULT_RATE, (1, 1), 1);
		assert!(serve.offer(from, 9, vec![0; 10]));
		assert!(!serve.takes(&from, super::HEADERS_TAG));
		let serve = Mutex::new(serve);
		listener.serving = Some(Arc::new(super::Serving { serve }));
		let (held, holding) = mpsc::channel();
		let (done, until) = mpsc::channel::<()>();
		let holder = {
			let shared = Arc::clone(&shared);
			thread::spawn(move || {
				let guard = chained(&shared);
				held.send(()).unwrap();
				let _ = until.recv_timeout(Duration::from_secs(3));
				drop(guard);
			})
		};
		holding.recv().unwrap();
		let asks = Message::GetHeaders {
			echo: ours,
			from: 0,
			count: 64,
		};
		let began = Instant::now();
		listener.take(&mut Request::new(0, from, 0), &asks.encode());
		let took = began.elapsed();
		let _ = done.send(());
		holder.join().unwrap();
		assert!(
			took < Duration::from_secs(2),
			"the chain was taken to read headers that there was no room to send: {:?}",
			took
		);
		let _ = fs::remove_dir_all(&dir);
	}

	/// Grows the chain of `shared` by `count` blocks whose miner had
	/// something to say, each something of its own: the node has the
	/// leaves of each, as it has those of the blocks of its own making.
	/// Their ids.
	fn leafed(shared: &Shared, count: u32) -> Vec<Digest> {
		let mut guard = chained(shared);
		let Chained { chain, aux, .. } = &mut *guard;
		let mut ids = Vec::new();
		for n in 1..=count {
			let mut leaves = auxiliary::NONE;
			leaves[3][..4].copy_from_slice(&n.to_be_bytes());
			// (Each at its time by the schedule, so that the work of a
			// block is no more than that of the one before.)
			let time = chain.header(&chain.best()).unwrap().time + 600;
			let reward = Transaction {
				inputs: Vec::new(),
				outputs: vec![Output {
					key: [1; 32],
					amount: chain::subsidy(chain.height() + 1),
					memo: [0; MEMO],
				}],
				operations: Vec::new(),
				..Transaction::default()
			};
			let aux_of = auxiliary::root(&leaves);
			let mut block = chain.build(vec![reward], time, aux_of).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain.take_header(&block.header, time).unwrap();
			assert_eq!(chain.take_body(&id, block.body.clone()), Ok(true));
			assert!(aux.mined(&id, &leaves).is_some());
			ids.push(id);
		}
		ids
	}

	/// A peer of the node of `listener`, at an address of this machine,
	/// that asks it for the leaves of each of `ids` in turn, `asks` times
	/// in all and as fast as the node takes them, each time with the
	/// cookie that the node gave it. The node has its pace, as a node
	/// that runs has. How many bytes came to the node of that asking,
	/// how many bytes of LEAVES came to the peer for it, in how many
	/// messages, and how many datagrams wait to be sent at the node's
	/// pace.
	fn asked_for_leaves(
		listener: &mut Listener,
		ids: &[Digest],
		asks: usize,
	) -> (usize, usize, usize, usize) {
		use crate::serve::{self, Serve};
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		peer.set_read_timeout(Some(PATIENCE)).unwrap();
		let from = peer.local_addr().unwrap();
		let Message::Hello { cookie, .. } = listener.peers.hello(&from, time::now()) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [9; 32],
			echo: cookie,
			cookie: [5; 16],
		};
		listener.take(&mut Request::new(0, from, 0), &ack.encode());
		assert_eq!(listener.peers.len(), 1);
		let mut datagram = [0u8; 1500];
		let mut ours = None;
		while ours.is_none() {
			let (len, _) = peer.recv_from(&mut datagram).unwrap();
			if let Ok(Message::GetPeers { cookie, .. }) = Message::decode(&datagram[..len]) {
				ours = Some(cookie);
			}
		}
		let ours = ours.expect("a GET_PEERS");
		let queue = (serve::DEFAULT_QUEUE, serve::DEFAULT_QUEUE_EACH);
		let serve = Serve::new(serve::DEFAULT_RATE, queue, serve::DEFAULT_AT_ONCE);
		let serve = Mutex::new(serve);
		listener.serving = Some(Arc::new(super::Serving { serve }));
		// What has come to the peer is counted after each asking, so that
		// none of it is lost for want of room where it waits to be read.
		let (mut came, mut sent, mut told) = (0, 0, 0);
		let mut gather = |peer: &UdpSocket| {
			while let Ok((len, _)) = peer.recv_from(&mut datagram) {
				if let Ok(Message::Leaves { .. }) = Message::decode(&datagram[..len]) {
					sent += len;
					told += 1;
				}
			}
		};
		peer.set_nonblocking(true).unwrap();
		for n in 0..asks {
			let get = Message::GetLeaves {
				echo: ours,
				id: ids[n % ids.len()],
			};
			let get = get.encode();
			came += get.len();
			listener.take(&mut Request::new(0, from, get.len()), &get);
			gather(&peer);
		}
		// (And what is still on its way.)
		peer.set_nonblocking(false).unwrap();
		let a_moment = Duration::from_millis(100);
		peer.set_read_timeout(Some(a_moment)).unwrap();
		gather(&peer);
		let serving = listener.serving.as_ref().unwrap();
		let waits = serving.serve.lock().unwrap().waiting().0;
		(came, sent, told, waits)
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_leaves_asked_again_and_again_not_sent_many_times_the_bytes() {
		// A peer asks for the leaves of the one block two thousand times,
		// as fast as the node takes it: an honest peer asks once, and
		// again after some seconds if they did not come. Each asking is
		// 54 bytes, and the leaves are 566: they are not sent for each
		// asking at once, beside the node's pace, which is what parts
		// and headers are held to.
		let test = "server_leaves_asked_again_and_again";
		let (dir, mut listener, _) = listening(test, false);
		let shared = listener.chain.clone().unwrap();
		let ids = leafed(&shared, 1);
		let (came, sent, told, waits) = asked_for_leaves(&mut listener, &ids, 2000);
		// It is given them: they are sent, or wait their turn.
		assert!(
			told > 0 || waits > 0,
			"the peer that asked was not given the leaves"
		);
		assert!(
			sent <= came,
			"{} bytes of asking for the leaves of one block, from one peer, were answered at \
			 once with {} bytes: {} LEAVES",
			came,
			sent,
			told
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_leaves_of_many_blocks_asked_not_sent_many_times_the_bytes() {
		// The same, of a peer that asks for the leaves of two hundred
		// blocks, one after another, five times round: so that it asks
		// for those of no block more than a few times. Every block of a
		// miner that votes has leaves, and the node keeps those of each
		// block that it keeps: a node that is held to give the leaves of
		// a block to a peer only once in a while is still had to send
		// ten times what it is sent, by a peer that goes through the
		// blocks. An honest peer asks for those of a few blocks at once.
		let test = "server_leaves_of_many_blocks_asked";
		let (dir, mut listener, _) = listening(test, false);
		let shared = listener.chain.clone().unwrap();
		let ids = leafed(&shared, 200);
		let (came, sent, told, waits) = asked_for_leaves(&mut listener, &ids, 5 * ids.len());
		assert!(
			told > 0 || waits > 0,
			"the peer that asked was not given the leaves"
		);
		assert!(
			sent <= came,
			"{} bytes of asking for the leaves of {} blocks, from one peer, were answered at \
			 once with {} bytes: {} LEAVES",
			came,
			ids.len(),
			sent,
			told
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_onion_relays_made_again_only_when_other() {
		// The relays that ways go through are had for each message, under
		// the chain: they are made again only when the files in force are
		// other, or a relay known by a name is found somewhere other than
		// before. Else they are as they were, not made again from files
		// of as many as thousands of relays each.
		let (dir, listener, _) = listening("server_onion_relays_made_again", false);
		let shared = listener.chain.clone().unwrap();
		let mut guard = chained(&shared);
		let id = |at: u8| crate::address::encode(&[at; 32]);
		let text = format!(
			"mode onion\nrelay {} relay.example.org:3737\nrelay {} 10.0.0.2:3737\n\
			 relay {} 10.0.0.4:3737\n",
			id(1),
			id(2),
			id(4)
		);
		guard.consensus.force(text.as_bytes());
		let first = guard.onion_relays();
		let at = |relays: &[crate::routed::Listed]| {
			relays.iter().map(|relay| relay.1).collect::<Vec<_>>()
		};
		let (two, four) = (
			SocketAddr::from(([10, 0, 0, 2], 3737)),
			SocketAddr::from(([10, 0, 0, 4], 3737)),
		);
		assert_eq!(at(&first), [two, four]);
		assert!(
			Arc::ptr_eq(&first, &guard.onion_relays()),
			"the relays were made again, with nothing other"
		);
		// Looked up and not found: as it was.
		guard.found_at(String::from("relay.example.org:3737"), None, 1);
		assert!(Arc::ptr_eq(&first, &guard.onion_relays()));
		// Found: it is there.
		let found = SocketAddr::from(([10, 0, 0, 1], 3737));
		guard.found_at(String::from("relay.example.org:3737"), Some(found), 2);
		let second = guard.onion_relays();
		assert_eq!(at(&second), [found, two, four]);
		// Another file in force.
		let other = format!(
			"mode onion\nrelay {} 10.0.0.3:3737\nrelay {} 10.0.0.2:3737\nrelay {} 10.0.0.4:3737\n",
			id(5),
			id(2),
			id(4)
		);
		guard.consensus.force(other.as_bytes());
		let three = SocketAddr::from(([10, 0, 0, 3], 3737));
		assert_eq!(at(&guard.onion_relays()), [two, four, three]);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_wallet_not_told_to_seeds_while_votes_are_not_had() {
		// A network in onion mode: every block of the window that decided
		// voted for a file of relays. A node that begins then has the
		// chain, and not yet the leaves of its blocks, which it has only
		// now asked its peers for: so it cannot know what the miners voted
		// for. It is not to take that for nobody having voted, and the
		// network for one in init mode: and so say where its wallet is to
		// the seeds, as itself and from its own address, which is what
		// onion mode keeps from them.
		use crate::auxiliary::{Aux, NONE};
		use crate::chain::test::{grown_with, network as quick};
		let (dir, listener, _) = listening("server_wallet_not_told_to_seeds", false);
		let shared = listener.chain.clone().unwrap();
		let mut guard = chained(&shared);
		let relay = |at: u8| crate::address::encode(&[at; 32]);
		let file = format!(
			"mode onion\nrelay {} 10.0.0.1:3737\nrelay {} 10.0.0.2:3737\nrelay {} 10.0.0.3:3737\n",
			relay(1),
			relay(2),
			relay(3)
		)
		.into_bytes();
		let hash = consensus::file_hash(&file);
		let mut leaves = NONE;
		leaves[consensus::VOTE] = hash;
		let root = auxiliary::root(&leaves);
		// Well past the boundary, and past the grace of a change.
		let mut chain = Chain::new(quick());
		let mut told = Aux::new(NONE);
		while chain.height() < consensus::EPOCH + 4 * consensus::GRACE {
			let id = grown_with(&mut chain, root);
			told.mined(&id, &leaves);
		}
		// The seeds, each of them a peer; and a wallet's id.
		let seeds: Vec<SocketAddr> = (1..=3)
			.map(|at| SocketAddr::from(([10, 1, 0, at], 3737)))
			.collect();
		let reachable: Vec<(SocketAddr, message::Cookie)> =
			seeds.iter().map(|seed| (*seed, [7; 16])).collect();
		let wallet = [9; 32];
		let node = &mut *guard;
		node.chain = chain;
		node.seeds = seeds.iter().copied().map(Some).collect();
		// A node that has the leaves, and the file: it is onion mode, and
		// the seeds are told nothing.
		node.aux = told;
		node.consensus = consensus::Consensus::new(Vec::new());
		assert!(node.consensus.came(&hash, file));
		node.consensus.look(&node.chain, &node.aux);
		assert_eq!(node.consensus.current().0.mode, consensus::Mode::Onion);
		assert_eq!(node.own_points(&wallet, &seeds).1, Vec::<SocketAddr>::new());
		// The one that begins, as its first tick with peers has it: the
		// leaves are asked for, a few of them, the votes are looked at,
		// and where the wallet is to be said is made out.
		node.aux = Aux::new(NONE);
		node.consensus = consensus::Consensus::new(Vec::new());
		let asked = node.aux.wanted(&node.chain, &reachable, time::now());
		assert_eq!(asked.len(), auxiliary::AT_ONCE);
		node.consensus.look(&node.chain, &node.aux);
		let direct = node.own_points(&wallet, &seeds).1;
		assert!(
			direct.is_empty(),
			"a node that has none of the votes yet, and has but now asked for them, takes the \
			 network to be in init mode, and its wallet is said from its own address to the \
			 seeds {:?}",
			direct
		);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	/// A consensus file of onion mode, of three relays at `10.net.0.1`
	/// and the two after it, with `more` after them: and its hash.
	fn relays_file(net: u8, more: &str) -> (Vec<u8>, Digest) {
		let relay = |at: u8| {
			let id = crate::address::encode(&[net.wrapping_mul(16) + at; 32]);
			format!("relay {} 10.{}.0.{}:3737\n", id, net, at)
		};
		let file = format!("mode onion\n{}{}{}{}", relay(1), relay(2), relay(3), more).into_bytes();
		let hash = consensus::file_hash(&file);
		(file, hash)
	}

	/// Grows `chain` by a block that votes for the consensus file of the
	/// hash `hash`, and has `aux` have its leaves.
	fn grown_voting(chain: &mut Chain, aux: &mut auxiliary::Aux, hash: &Digest) {
		let mut leaves = auxiliary::NONE;
		leaves[consensus::VOTE] = *hash;
		let id = crate::chain::test::grown_with(chain, auxiliary::root(&leaves));
		aux.mined(&id, &leaves);
	}

	/// A chain as a node has it that is behind `whole`: it has every
	/// header of `whole`, and has applied its blocks to the height
	/// `applied` and no further.
	fn behind_of(whole: &Chain, applied: u32) -> Chain {
		let mut chain = Chain::new(crate::chain::test::network());
		for height in 1..=whole.height() {
			let header = whole.header_at(height).unwrap();
			match height <= applied {
				// (Made again as it was made: the same block.)
				true => assert_eq!(
					crate::chain::test::grown_with(&mut chain, header.aux),
					header.id()
				),
				false => assert_eq!(chain.take_header(&header, header.time), Ok(header.id())),
			}
		}
		assert_eq!(
			(chain.height(), chain.known_height()),
			(applied, whole.height())
		);
		chain
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_file_of_one_vote_not_gone_by_while_the_node_is_a_day_behind() {
		// A node that begins from a proof begins a day of blocks under the
		// best header, and applies that day's blocks itself. While it
		// does, the last boundary under its own height is the one before
		// the network's last, and the votes that it counts are those of
		// the window before. The file most voted for then is one that
		// nobody votes for now: every node that is where the chain is has
		// let go of it, and however many peers are asked for it, it comes
		// of none. A miner that votes in one block of each window for a
		// file of its own relays has that file voted for still, and so
		// held, and given, by every node. The node that is behind is not
		// to go by that file of one vote, the only one of the old window
		// that is to be had: by the headers that it has it knows itself a
		// day behind, and what the network goes by it cannot know yet.
		use crate::auxiliary::{Aux, NONE};
		use crate::chain::test::network as quick;
		let (dir, listener, _) = listening("server_file_of_one_vote_a_day_behind", false);
		let shared = listener.chain.clone().unwrap();
		let mut guard = chained(&shared);
		let (before, before_hash) = relays_file(0, "");
		let (now, now_hash) = relays_file(0, "# another\n");
		let (one, one_hash) = relays_file(9, "");
		// The window before votes for the one file, the last window for the
		// other, and a block of each for the file of the one miner: and on
		// past the grace of the change.
		let (first, second) = (consensus::EPOCH, 2 * consensus::EPOCH);
		let tip = second + 2 * consensus::GRACE;
		let mut whole = Chain::new(quick());
		let mut told = Aux::new(NONE);
		while whole.height() < tip {
			let vote = match whole.height() {
				height if height % consensus::EPOCH == 70 => one_hash,
				height if height < first => before_hash,
				_ => now_hash,
			};
			grown_voting(&mut whole, &mut told, &vote);
		}
		// A node that is where the chain is: it goes by the file of the
		// last window, and holds the file of the one miner, which is voted
		// for still. (The file of the window before, which nobody votes
		// for now, such a node lets go of when the change is over.)
		let mut along = consensus::Consensus::new(Vec::new());
		for (hash, file) in [(before_hash, &before), (now_hash, &now), (one_hash, &one)] {
			assert!(along.came(&hash, file.clone()));
		}
		along.look(&whole, &told);
		let votes = consensus::EPOCH - 1;
		assert_eq!(along.current().0.winner, Some((now_hash, votes)));
		assert_eq!(along.file(&whole, &one_hash), Some(one.clone()));
		// The node that begins: a day of blocks under that, past the wait
		// of the boundary before, with every header, and the leaves of
		// every block that it has applied.
		let seeds: Vec<SocketAddr> = (1..=3)
			.map(|at| SocketAddr::from(([10, 1, 0, at], 3737)))
			.collect();
		let wallet = [9; 32];
		let node = &mut *guard;
		node.chain = behind_of(&whole, tip - consensus::WINDOW);
		assert!(node.chain.height() >= first + consensus::WAIT);
		assert_eq!(
			node.sync.behind(&node.chain, time::now()),
			sync::Behind::Blocks {
				best: whole.best(),
				height: tip
			}
		);
		node.seeds = seeds.iter().copied().map(Some).collect();
		node.aux = told;
		node.consensus = consensus::Consensus::new(Vec::new());
		// What its peers hold of what it wants, they give it. The file of
		// the window before it asks for again and again, as the tick does,
		// of every peer many times over: and it comes of none.
		assert!(node.consensus.came(&one_hash, one));
		assert!(node.consensus.came(&now_hash, now));
		for _ in 0..64 {
			let looked = node.consensus.look(&node.chain, &node.aux);
			assert_eq!(looked.wanted, [before_hash]);
			node.consensus.asked(&before_hash);
		}
		node.consensus.look(&node.chain, &node.aux);
		// The relays that its ways go through, and that are made its peers;
		// and where its wallet is said to be.
		let relays = node.onion_relays();
		let (by_ways, direct) = node.own_points(&wallet, &seeds);
		let theirs =
			|at: &SocketAddr| matches!(at.ip(), std::net::IpAddr::V4(ip) if ip.octets()[1] == 9);
		let mut gone_by: Vec<SocketAddr> = (relays.iter().chain(&by_ways))
			.map(|relay| relay.1)
			.filter(theirs)
			.collect();
		gone_by.sort();
		gone_by.dedup();
		assert!(
			gone_by.is_empty(),
			"a node at block {}, that has the headers to block {}, goes by the file of 1 vote of \
			 the window that ended at block {}, the file of {} votes being had of nobody now: \
			 its ways go through, and its wallet is said at, the one miner's relays {:?}",
			node.chain.height(),
			tip,
			first,
			votes,
			gone_by
		);
		// Nor is the network taken to be in init mode meanwhile.
		assert!(
			direct.is_empty(),
			"the wallet is said from the node's own address to the seeds {:?}",
			direct
		);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_wallet_not_told_to_seeds_while_the_node_is_behind() {
		// A network in onion mode, whose file was another in the window
		// before the last, as it is whenever the relays change. A node
		// that begins has every header, and has applied none of the
		// blocks yet, the outputs that it is to begin from being long in
		// coming: it is at no height, under the first boundary, where
		// nothing is decided. Or it has begun a day under the best header,
		// with every vote of the window before, whose file every peer has
		// let go of. Either way it knows by its headers that it is behind,
		// and so that it knows not what the network goes by: it is not to
		// take the network to be in init mode, and say where its wallet
		// is to the seeds, as itself and from its own address.
		use crate::auxiliary::{Aux, NONE};
		use crate::chain::test::network as quick;
		let (dir, listener, _) = listening("server_wallet_not_told_while_behind", false);
		let shared = listener.chain.clone().unwrap();
		let mut guard = chained(&shared);
		let (_, before_hash) = relays_file(0, "");
		let (now, now_hash) = relays_file(0, "# another\n");
		let tip = 2 * consensus::EPOCH + 2 * consensus::GRACE;
		let mut whole = Chain::new(quick());
		let mut told = Aux::new(NONE);
		while whole.height() < tip {
			let vote = match whole.height() < consensus::EPOCH {
				true => before_hash,
				false => now_hash,
			};
			grown_voting(&mut whole, &mut told, &vote);
		}
		let seeds: Vec<SocketAddr> = (1..=3)
			.map(|at| SocketAddr::from(([10, 1, 0, at], 3737)))
			.collect();
		let wallet = [9; 32];
		let node = &mut *guard;
		node.seeds = seeds.iter().copied().map(Some).collect();
		for applied in [0, tip - consensus::WINDOW] {
			node.chain = behind_of(&whole, applied);
			assert_ne!(node.sync.behind(&node.chain, time::now()), sync::Behind::No);
			node.aux = Aux::new(NONE);
			for height in 1..=applied {
				let mut leaves = NONE;
				leaves[consensus::VOTE] = match height <= consensus::EPOCH {
					true => before_hash,
					false => now_hash,
				};
				node.aux.mined(&node.chain.at(height).unwrap(), &leaves);
			}
			node.consensus = consensus::Consensus::new(Vec::new());
			// What it wants that its peers hold, they give it: the file of
			// the window before is asked for many times, and comes of none.
			for _ in 0..64 {
				let looked = node.consensus.look(&node.chain, &node.aux);
				for hash in looked.wanted {
					match hash == now_hash {
						true => assert!(node.consensus.came(&hash, now.clone())),
						false => node.consensus.asked(&hash),
					}
				}
			}
			node.consensus.look(&node.chain, &node.aux);
			let direct = node.own_points(&wallet, &seeds).1;
			assert!(
				direct.is_empty(),
				"a node at block {}, that has the headers to block {}, takes the network to be \
				 in init mode, and its wallet is said from its own address to the seeds {:?}",
				applied,
				tip,
				direct
			);
		}
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_wallet_not_told_to_seeds_while_the_file_voted_for_is_coming() {
		// A network in onion mode: every block of the window that decided
		// voted for one file of relays, and nobody for any other. A node
		// that begins has the chain, and the leaves of its blocks have
		// come; the file it has asked of two peers, neither of which has
		// answered yet. No lesser file is in force with it meanwhile, as
		// there is none: but neither is the network to be taken for one in
		// init mode, nothing being in force, and the wallet said to the
		// seeds from the node's own address, which is what the file, when
		// it comes, is there to keep from them.
		use crate::auxiliary::{Aux, NONE};
		use crate::chain::test::network as quick;
		let (dir, listener, _) = listening("server_wallet_not_told_file_coming", false);
		let shared = listener.chain.clone().unwrap();
		let mut guard = chained(&shared);
		let (_, hash) = relays_file(0, "");
		let mut chain = Chain::new(quick());
		let mut told = Aux::new(NONE);
		while chain.height() < consensus::EPOCH + 4 * consensus::GRACE {
			grown_voting(&mut chain, &mut told, &hash);
		}
		let seeds: Vec<SocketAddr> = (1..=3)
			.map(|at| SocketAddr::from(([10, 1, 0, at], 3737)))
			.collect();
		let wallet = [9; 32];
		let node = &mut *guard;
		node.chain = chain;
		assert_eq!(node.sync.behind(&node.chain, time::now()), sync::Behind::No);
		node.seeds = seeds.iter().copied().map(Some).collect();
		node.aux = told;
		node.consensus = consensus::Consensus::new(Vec::new());
		// Looked at, and the file asked for, as the tick does: twice, of a
		// peer each time.
		for _ in 0..2 {
			let looked = node.consensus.look(&node.chain, &node.aux);
			assert_eq!(looked.wanted, [hash]);
			node.consensus.asked(&hash);
		}
		node.consensus.look(&node.chain, &node.aux);
		let (_, decided, _) = node.consensus.votes();
		assert_eq!(decided.counts, [(hash, consensus::EPOCH, consensus::EPOCH)]);
		let direct = node.own_points(&wallet, &seeds).1;
		assert!(
			direct.is_empty(),
			"a node that has every vote, all {} of them for one file, which it has asked for but \
			 {} times, takes the network to be in init mode, and its wallet is said from its \
			 own address to the seeds {:?}",
			consensus::EPOCH,
			node.consensus.times_asked(&hash),
			direct
		);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	/// A network in onion mode, as a node comes to it: a chain of `blocks`
	/// blocks, every one of which votes for a file of three relays; with
	/// that file, and the leaves that each of the blocks has.
	fn voted_onion(blocks: u32) -> (Chain, Vec<u8>, auxiliary::Leaves) {
		use crate::chain::test::{grown_with, network as quick};
		let relay = |at: u8| crate::address::encode(&[at; 32]);
		let file = format!(
			"mode onion\nrelay {} 10.0.0.1:3737\nrelay {} 10.0.0.2:3737\nrelay {} 10.0.0.3:3737\n",
			relay(1),
			relay(2),
			relay(3)
		)
		.into_bytes();
		let mut leaves = auxiliary::NONE;
		leaves[consensus::VOTE] = consensus::file_hash(&file);
		let root = auxiliary::root(&leaves);
		let mut chain = Chain::new(quick());
		while chain.height() < blocks {
			grown_with(&mut chain, root);
		}
		(chain, file, leaves)
	}

	/// Three seeds, and each of them as a peer that can be asked.
	fn seeds_that_are_peers() -> (Vec<SocketAddr>, Vec<(SocketAddr, message::Cookie)>) {
		let seeds: Vec<SocketAddr> = (1..=3)
			.map(|at| SocketAddr::from(([10, 1, 0, at], 3737)))
			.collect();
		let reachable = seeds.iter().map(|seed| (*seed, [7; 16])).collect();
		(seeds, reachable)
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_wallet_not_told_to_seeds_while_the_chain_is_not_had() {
		// Before the votes, the blocks: a node that is new has none of the
		// chain yet. It has the headers, which its peers gave it first,
		// and knows by them that there is a chain of a window and more
		// that it has not: but its own is at its beginning, where nothing
		// was ever voted, no vote is missing, and there are no leaves to
		// ask for. It is not to take the network to be in init mode by
		// that, and say where its wallet is to the seeds from its own
		// address, all the while the chain is coming: the chain that it
		// has not is one whose every block votes for a file of relays.
		use crate::auxiliary::{Aux, NONE};
		use crate::chain::test::network as quick;
		let (dir, listener, _) = listening("server_wallet_not_told_chain_not_had", false);
		let shared = listener.chain.clone().unwrap();
		let mut guard = chained(&shared);
		let (ahead, _, _) = voted_onion(consensus::EPOCH + 4 * consensus::GRACE);
		let mut chain = Chain::new(quick());
		for height in 1..=ahead.height() {
			let header = ahead.header_at(height).unwrap();
			chain.take_header(&header, header.time).unwrap();
		}
		let (seeds, reachable) = seeds_that_are_peers();
		let wallet = [9; 32];
		let node = &mut *guard;
		node.chain = chain;
		node.seeds = seeds.iter().copied().map(Some).collect();
		node.aux = Aux::new(NONE);
		node.consensus = consensus::Consensus::new(Vec::new());
		// It has no block, and knows itself to be behind.
		let now = time::now();
		assert_eq!(node.chain.height(), 0);
		let behind = node.sync.behind(&node.chain, now);
		assert!(
			matches!(behind, sync::Behind::Blocks { height, .. } if height == ahead.height()),
			"{:?}",
			behind
		);
		// A tick of it, with the seeds for its peers.
		let asked = node.aux.wanted(&node.chain, &reachable, now);
		assert!(asked.is_empty(), "leaves asked for of no block");
		node.consensus.look(&node.chain, &node.aux);
		let direct = node.own_points(&wallet, &seeds).1;
		assert!(
			direct.is_empty(),
			"a node that has no block yet of a chain of {} that it knows of takes the network to \
			 be in init mode, and its wallet is said from its own address to the seeds {:?}",
			ahead.height(),
			direct
		);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_wallet_not_told_to_seeds_by_a_node_that_was_away() {
		// Not a node that begins, but one that ran: it had the leaves and
		// the file, and went by the relays, as it knew to. Then it was
		// away for a day, stopped or cut off, and when it is back the
		// blocks of a window and more come to it one after another, far
		// quicker than their leaves, which are asked for a few at a tick.
		// So it is past a boundary whose window it has next to none of
		// the votes of, and has but now asked for them. What it knew is
		// not to give way to init mode for that, nor its wallet to be
		// said to the seeds: the blocks that came all vote as before.
		use crate::auxiliary::{Aux, NONE};
		use crate::chain::test::grown_with;
		let (dir, listener, _) = listening("server_wallet_not_told_by_one_away", false);
		let shared = listener.chain.clone().unwrap();
		let mut guard = chained(&shared);
		let (chain, file, leaves) = voted_onion(consensus::EPOCH + 4 * consensus::GRACE);
		let hash = consensus::file_hash(&file);
		let (seeds, reachable) = seeds_that_are_peers();
		let wallet = [9; 32];
		let node = &mut *guard;
		node.chain = chain;
		node.seeds = seeds.iter().copied().map(Some).collect();
		// As it ran: every block's leaves, and the file. Onion mode, and
		// the seeds told nothing.
		node.aux = Aux::new(NONE);
		for height in 1..=node.chain.height() {
			let id = node.chain.at(height).unwrap();
			node.aux.mined(&id, &leaves);
		}
		node.consensus = consensus::Consensus::new(Vec::new());
		assert!(node.consensus.came(&hash, file));
		node.consensus.look(&node.chain, &node.aux);
		assert_eq!(node.consensus.current().0.mode, consensus::Mode::Onion);
		assert_eq!(node.own_points(&wallet, &seeds).1, Vec::<SocketAddr>::new());
		// A window of blocks comes, and the tick after them: the leaves
		// are asked for, a few of them, and the votes looked at.
		let root = auxiliary::root(&leaves);
		while node.chain.height() < 2 * consensus::EPOCH + 4 * consensus::GRACE {
			grown_with(&mut node.chain, root);
		}
		let asked = node.aux.wanted(&node.chain, &reachable, time::now());
		assert_eq!(asked.len(), auxiliary::AT_ONCE);
		node.consensus.look(&node.chain, &node.aux);
		let direct = node.own_points(&wallet, &seeds).1;
		assert!(
			direct.is_empty(),
			"a node that knew the network to be in onion mode, and has but now asked for the \
			 votes of the blocks that came while it was away, takes it to be in {} mode, and its \
			 wallet is said from its own address to the seeds {:?}",
			node.consensus.current().0.mode,
			direct
		);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_wallet_not_told_to_seeds_once_the_votes_have_come() {
		// The node that begins, a little later. Its peers answer all that
		// it asks, and in some twenty ticks it has every block's leaves,
		// and the file: it is onion mode, and it knows it. But what it
		// took the network for meanwhile was no more than its own not
		// knowing: no node ever went by init mode, and init mode is not to
		// stand beside the file for blocks more as though the network had
		// changed from it, the wallet said to the seeds all the while and
		// whoever sends from here going to them.
		use crate::auxiliary::{Aux, NONE};
		let (dir, listener, _) = listening("server_wallet_not_told_once_votes_came", false);
		let shared = listener.chain.clone().unwrap();
		let mut guard = chained(&shared);
		let (chain, file, leaves) = voted_onion(consensus::EPOCH + 4 * consensus::GRACE);
		let hash = consensus::file_hash(&file);
		let (seeds, reachable) = seeds_that_are_peers();
		let (wallet, paid) = ([9; 32], [8; 32]);
		let node = &mut *guard;
		node.chain = chain;
		node.seeds = seeds.iter().copied().map(Some).collect();
		node.aux = Aux::new(NONE);
		node.consensus = consensus::Consensus::new(Vec::new());
		// Its ticks, as the first has it: the leaves are asked for, a few
		// of them, and the votes looked at, and the file asked for. What
		// was asked for comes before the next.
		let now = time::now();
		let mut ticks = 0;
		loop {
			let asked = node.aux.wanted(&node.chain, &reachable, now);
			let looked = node.consensus.look(&node.chain, &node.aux);
			if asked.is_empty() && looked.wanted.is_empty() {
				break;
			}
			for (peer, message) in asked {
				let Message::GetLeaves { id, .. } = message else {
					panic!("not GET_LEAVES");
				};
				assert_eq!(node.aux.came(&node.chain, &peer, &id, &leaves), Ok(()));
			}
			if looked.wanted.contains(&hash) {
				assert!(node.consensus.came(&hash, file.clone()));
			}
			ticks += 1;
			assert!(ticks < 100, "the leaves never all came");
		}
		// All is had, and the file is in force.
		let (decided, lacking) = {
			let (_, decided, lacking) = node.consensus.votes();
			(decided.missing.len(), lacking.cloned())
		};
		assert_eq!((decided, lacking), (0, None));
		let current = node.consensus.current().0;
		assert_eq!(
			(current.mode, current.winner.map(|(hash, _)| hash)),
			(consensus::Mode::Onion, Some(hash))
		);
		let direct = node.own_points(&wallet, &seeds).1;
		let sent: Vec<SocketAddr> = match node.by_ways() {
			true => Vec::new(),
			false => node.reached_at(&paid),
		};
		assert!(
			direct.is_empty() && sent.is_empty(),
			"every vote has come, after {} ticks, and the file is in force: but init mode, which \
			 was never in force, stands beside it, so that the wallet is still said from its own \
			 address to the seeds {:?}, and what is sent from here to another wallet goes to the \
			 seeds {:?}",
			ticks,
			direct,
			sent
		);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_payment_not_sent_by_seeds_while_votes_are_not_had() {
		// The other way of it: not where the node's own wallet is said to
		// be, but where it goes to pay another. In onion mode the wallet
		// that is paid is asked after at relays, by ways. A node that has
		// none of the votes yet, and has but now asked for them, is not to
		// take the seeds for where that wallet is reached, and go to them
		// as itself, from its own address: the seeds then learn who pays
		// whom, which is what onion mode keeps from them.
		use crate::auxiliary::{Aux, NONE};
		let (dir, listener, _) = listening("server_payment_not_sent_by_seeds", false);
		let shared = listener.chain.clone().unwrap();
		let mut guard = chained(&shared);
		let (chain, file, leaves) = voted_onion(consensus::EPOCH + 4 * consensus::GRACE);
		let hash = consensus::file_hash(&file);
		let (seeds, reachable) = seeds_that_are_peers();
		let paid = [8; 32];
		let node = &mut *guard;
		node.chain = chain;
		node.seeds = seeds.iter().copied().map(Some).collect();
		// A node that has the leaves, and the file: it goes by ways, to
		// relays of the file, and to no seed.
		node.aux = Aux::new(NONE);
		for height in 1..=node.chain.height() {
			let id = node.chain.at(height).unwrap();
			node.aux.mined(&id, &leaves);
		}
		node.consensus = consensus::Consensus::new(Vec::new());
		assert!(node.consensus.came(&hash, file));
		node.consensus.look(&node.chain, &node.aux);
		assert!(node.by_ways());
		let relays = node.reached_at(&paid);
		assert!(!relays.is_empty() && relays.iter().all(|relay| !seeds.contains(relay)));
		// The one that begins, as its first tick with peers has it.
		node.aux = Aux::new(NONE);
		node.consensus = consensus::Consensus::new(Vec::new());
		let asked = node.aux.wanted(&node.chain, &reachable, time::now());
		assert_eq!(asked.len(), auxiliary::AT_ONCE);
		node.consensus.look(&node.chain, &node.aux);
		// (What is sent goes by ways; or, where the node does not go by
		// ways, to those of the nodes that the wallet is reached at that
		// are peers, as the seeds here all are.)
		let sent: Vec<SocketAddr> = match node.by_ways() {
			true => Vec::new(),
			false => node.reached_at(&paid),
		};
		assert!(
			sent.is_empty(),
			"a node that has none of the votes yet, and has but now asked for them, takes the \
			 network to be in init mode, and what it sends to another wallet goes from its own \
			 address to the seeds {:?}",
			sent
		);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_own_transaction_not_told_of_while_votes_are_not_had() {
		// And the wallet's own transaction. In onion mode this node tells
		// of it to none of its peers: a relay is given it along a way, and
		// tells of it as its own, so that nobody learns from where it was
		// first had whose it is. A node that has none of the votes yet,
		// and has but now asked for them, is not to take the network to be
		// in init mode and tell of it itself, to every peer and from its
		// own address: that is not undone when the votes come.
		use crate::auxiliary::{Aux, NONE};
		let (dir, mut listener, _) = listening("server_own_transaction_not_told_of", false);
		let shared = listener.chain.clone().unwrap();
		// A peer of the node.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.set_read_timeout(Some(PATIENCE)).unwrap();
		let from = sender.local_addr().unwrap();
		let Message::Hello { cookie, .. } = listener.peers.hello(&from, time::now()) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [9; 32],
			echo: cookie,
			cookie: [5; 16],
		};
		listener.take(&mut Request::new(0, from, 0), &ack.encode());
		let reachable = listener.peers.reachable();
		assert_eq!(reachable.len(), 1);
		// The chain, whose blocks all vote for the file, and each pay the
		// key of the chain's tests: and the node as its first tick with
		// peers has it.
		let (chain, _, _) = voted_onion(consensus::EPOCH + 4 * consensus::GRACE);
		let secret = Secret::new(&[6; 32], 2);
		let key = secret.public();
		let given = chain::subsidy(chain.height());
		let position = u64::from(chain.height()) - 1;
		let paid = chain.outputs().record(position).unwrap();
		assert_eq!(paid.commitment, commitment(&key.hash(), given));
		// The wallet's transaction, which spends what the last block paid:
		// it holds, so that it is for nothing of its own if it is not told
		// of.
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), position)], &[]);
		let transaction = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position,
				signature: secret.sign(0, &id),
			}],
			outputs: Vec::new(),
			..Transaction::default()
		};
		let id = transaction.id();
		{
			let mut guard = chained(&shared);
			let node = &mut *guard;
			node.chain = chain;
			node.aux = Aux::new(NONE);
			node.consensus = consensus::Consensus::new(Vec::new());
			let asked = node.aux.wanted(&node.chain, &reachable, time::now());
			assert_eq!(asked.len(), auxiliary::AT_ONCE);
			node.consensus.look(&node.chain, &node.aux);
			let state = (node.chain.outputs(), node.chain.names());
			let next = node.chain.height() + 1;
			assert_eq!(crate::pool::holds(&transaction, state, next), Ok(()));
		}
		let _ = listener.submit(transaction);
		// What the peer was sent, up to a mark that is sent after: it is
		// not to have been told of the transaction.
		let mark = [0xee; 32];
		let marked = Message::Have {
			echo: [5; 16],
			ids: vec![mark],
		};
		listener.send(from, &marked);
		let mut told = false;
		loop {
			let mut datagram = [0u8; 1500];
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			match Message::decode(&datagram[..len]) {
				Ok(Message::Have { ids, .. }) if ids.contains(&mark) => break,
				Ok(Message::Have { ids, .. }) => told |= ids.contains(&id),
				_ => {}
			}
		}
		assert!(
			!told,
			"a node that has none of the votes yet, and has but now asked for them, takes the \
			 network to be in init mode, and tells its peers of its wallet's own transaction \
			 itself, from its own address"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_state_paced() {
		// A piece of the state that is not kept already is made for a
		// peer that asks for parts of it only where its host has not had
		// too much read for it of late, and where there is room for what
		// it asks to be sent: as a block is. Else a peer that asks for
		// one piece after another, each a datagram, has the node read
		// the trie and hash it for each, and pushes all else out of
		// what is kept.
		use crate::serve::{self, Serve};
		let (dir, mut listener, _) = listening("server_state_paced", false);
		let shared = listener.chain.clone().unwrap();
		let first = chained(&shared).chain.at(0).unwrap();
		// The state as it was written, as a node that begins has it: of
		// the first block. (The store that is told of is none of the
		// chain's, which holds that: the state is not read by it.)
		let store = Store::open(&dir.join("other")).unwrap();
		fs::create_dir_all(dir.join("kept")).unwrap();
		let kept = state_in(&dir.join("kept"), first);
		let (updates, queue) = updates(100);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		listener.updates = updates;
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = sender.local_addr().unwrap();
		let reachable = [(from, [5; 16])];
		let id = sync::state_id(&first);
		let asked = |listener: &mut Listener| {
			let mut request = Request::new(0, from, 0);
			let runs = [(0, 1)];
			let asks = (&first, crate::message::ROOTS, 1, &runs[..]);
			listener.state(&shared, &reachable, from, asks, &mut request);
		};
		// The roots can be made, for a host that had nothing read for it.
		asked(&mut listener);
		assert!(listener.served.get(&id).is_some(), "not made at all");
		// Of a host that had much read for it of late: nothing.
		listener.served = Arc::default();
		listener
			.served
			.read(&from, 4 * READ_BURST as usize, time::now());
		asked(&mut listener);
		assert!(listener.served.get(&id).is_none(), "made too often");
		// Where what waits to be sent leaves no room for what it asks:
		// nothing is made either.
		listener.served = Arc::default();
		let mut serve = Serve::new(serve::DEFAULT_RATE, (1, 1), 1);
		assert!(serve.offer(from, 9, vec![0; 10]));
		assert!(!serve.takes(&from, 1));
		let serve = Mutex::new(serve);
		listener.serving = Some(Arc::new(super::Serving { serve }));
		asked(&mut listener);
		assert!(listener.served.get(&id).is_none(), "made with no room");
		drop((store, kept));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_state_kept_while_asked() {
		// A piece of the state is kept while a node that takes the state
		// of this one alone, as fast as a fast way bears, asks for other
		// pieces and then for what was lost of it: so that it is read once,
		// and counted against that node once. Here the node asks for some
		// hundreds of others, as many as come in a tenth of a second and
		// more, of the bytes that a piece has where a fifth of the outputs
		// are unspent.
		let served = Served::default();
		let piece = |n: u32| sync::piece_id(&[4; 32], n);
		let bytes = 2 + 205 * (2 + crate::outputs::Record::BYTES);
		served.put(piece(0), vec![1; bytes], served.forgotten());
		for n in 1..=400 {
			served.put(piece(n), vec![2; bytes], served.forgotten());
		}
		assert!(
			served.get(&piece(0)).is_some(),
			"read again for what was lost"
		);
		// But not without end: the bytes of them are bounded, and the
		// count, so that many small things are not looked through.
		for n in 401..=(401 + super::OTHERS_MOST as u32) {
			served.put(piece(n), vec![2; bytes], served.forgotten());
		}
		assert!(served.get(&piece(1)).is_none());
		let kept = served.wholes.lock().unwrap()[super::Kind::Other as usize].len();
		assert!(kept <= super::OTHERS_MOST && kept * bytes <= super::OTHERS_BYTES + bytes);
	}

	#[test]
	fn server_state_sent_made_up() {
		// What a host is sent of what is given in parts makes up for what
		// was read for it: so a peer that takes the state of this node
		// alone, all of each piece, is held by the node's pace and not by
		// how much was read for it. But only so far as it owes: what it is
		// sent of what is kept already, owing nothing, earns it no
		// reading after, and it is held as any other.
		let (dir, mut listener, block) = listening("server_state_sent_made_up", false);
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = sender.local_addr().unwrap();
		let reachable = [(from, [5; 16])];
		let shared = listener.chain.clone().unwrap();
		// A piece of twenty parts, kept as it was made.
		let id = [7; 32];
		let length = 20 * crate::message::PART_LEN;
		listener
			.served
			.put(id, vec![3; length], listener.served.forgotten());
		let taken = |listener: &mut Listener, runs: &[crate::message::Run]| {
			let mut request = Request::new(0, from, 0);
			listener.parts(&shared, &reachable, from, (&id, 1, runs), &mut request);
			request.sent[0].count
		};
		// A host that had as much read for it as it may: and is then sent
		// all of what was read, and may have more read.
		let now = time::now();
		listener.served.read(&from, READ_BURST as usize, now);
		assert!(!listener.served.may_read(&from, now));
		assert_eq!(taken(&mut listener, &[(0, 20)]), 20);
		assert!(listener.served.may_read(&from, time::now()));
		// So the blocks after a state that it took are read for it at once,
		// and not held by what was read of the state.
		let block_id = block.header.id();
		let mut request = Request::new(0, from, 0);
		let runs = [(0, 1)];
		listener.parts(
			&shared,
			&reachable,
			from,
			(&block_id, 1, &runs),
			&mut request,
		);
		assert!(listener.served.get(&block_id).is_some(), "the block held");
		// One that owes nothing is sent all of it, over and over: and is
		// then held, by what it has read, as though it had been sent none.
		listener.served = Arc::default();
		listener
			.served
			.put(id, vec![3; length], listener.served.forgotten());
		for _ in 0..100 {
			assert_eq!(taken(&mut listener, &[(0, 20)]), 20);
		}
		let now = time::now();
		listener.served.read(&from, READ_BURST as usize, now);
		assert!(!listener.served.may_read(&from, now));
		// And a part sent makes up for so much and no more.
		listener.served = Arc::default();
		listener
			.served
			.put(id, vec![3; length], listener.served.forgotten());
		let now = time::now();
		let over = 3 * crate::message::PART_LEN;
		listener.served.read(&from, READ_BURST as usize + over, now);
		assert_eq!(taken(&mut listener, &[(0, 2)]), 2);
		assert!(!listener.served.may_read(&from, now));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_state_flood_bounded() {
		// The attack of the audit's thirteenth finding, on the state as it
		// is counted now: a host asks for one part of piece after piece,
		// each of which is not kept, so that each is made again. It has
		// no more made for it than it is let have by the rate and what it
		// was sent, however many it asks for; and a block that was read
		// for another peer is kept all the while.
		let (dir, mut listener, block) = listening("server_state_flood_bounded", false);
		let shared = listener.chain.clone().unwrap();
		let first = chained(&shared).chain.at(0).unwrap();
		let store = Store::open(&dir.join("other")).unwrap();
		fs::create_dir_all(dir.join("kept")).unwrap();
		let kept = state_in(&dir.join("kept"), first);
		let (updates, queue) = updates(100);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		listener.updates = updates;
		let (honest, other) = (
			UdpSocket::bind("127.0.0.1:0").unwrap(),
			UdpSocket::bind("127.0.0.1:0").unwrap(),
		);
		let (honest, other) = (honest.local_addr().unwrap(), other.local_addr().unwrap());
		let reachable = [(honest, [5; 16]), (other, [6; 16])];
		let runs = [(0, 1)];
		let block_id = block.header.id();
		let mut request = Request::new(0, honest, 0);
		listener.parts(
			&shared,
			&reachable,
			honest,
			(&block_id, 1, &runs),
			&mut request,
		);
		assert!(listener.served.get(&block_id).is_some(), "not read at all");
		// The other, which had nearly all it may have read for it: so
		// that what it is let have is not lost in how long this takes.
		let id = sync::state_id(&first);
		let room = 8 * super::PIECE_LEAST as u64;
		let began = (Instant::now(), time::now());
		listener
			.served
			.read(&other, (READ_BURST - room) as usize, began.1);
		let (mut made, mut length) = (0u64, 0);
		let asks = 2000;
		for _ in 0..asks {
			// (Each as though it were another piece, not kept.)
			let mut wholes = listener.served.wholes.lock().unwrap();
			wholes[super::Kind::Other as usize].clear();
			drop(wholes);
			let mut request = Request::new(0, other, 0);
			let asked = (&first, crate::message::ROOTS, 1, &runs[..]);
			listener.state(&shared, &reachable, other, asked, &mut request);
			if let Some((_, roots)) = listener.served.get(&id) {
				(made, length) = (made + 1, roots.len());
			}
		}
		// Each that was made, counted as a piece at the least, less the
		// part that was sent of it: no more than the room it had, and
		// what the rate made up while it asked.
		let each = super::PIECE_LEAST.saturating_sub(length.min(crate::message::PART_LEN)) as u64;
		let ms = began.0.elapsed().as_millis() as u64 + 1;
		let let_have = room + super::READ_RATE * ms / 1000 + each;
		assert!(each > 0 && made > 0);
		assert!(
			made * each <= let_have,
			"{} made for a flood of {} in {} ms",
			made,
			asks,
			ms
		);
		assert!(
			listener.served.get(&block_id).is_some(),
			"block pushed out by pieces"
		);
		drop((store, kept));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_reads_for_nothing_not_set_by_hosts() {
		// As many hosts as may come to a node, each of which had nearly
		// all read for it of late that one host may, and was sent none of
		// it: each asks for a part past the end of a block that is not
		// kept. Such an asking is sent nothing, so nothing waits for it,
		// and the node's pace holds none of them, however little it is
		// let send. What the node reads for nothing is not to be set by
		// how many hosts ask: it reads for a few of them at the most, and
		// not for every one, some eleven gigabytes having been read of
		// late with nothing sent.
		use crate::serve::{self, Serve};
		const HOSTS: u8 = 240;
		let (dir, mut listener, block) =
			listening("server_reads_for_nothing_not_set_by_hosts", false);
		let shared = listener.chain.clone().unwrap();
		let id = block.header.id();
		// The node has its pace, as a node that runs has: nothing is sent
		// here but waits, and none of it goes.
		let queue = (serve::DEFAULT_QUEUE, serve::DEFAULT_QUEUE_EACH);
		let serve = Serve::new(serve::DEFAULT_RATE, queue, serve::DEFAULT_AT_ONCE);
		let serve = Mutex::new(serve);
		listener.serving = Some(Arc::new(super::Serving { serve }));
		let waiting = |listener: &Listener| {
			let serving = listener.serving.as_ref().unwrap();
			serving.serve.lock().unwrap().waiting().0
		};
		let forget = |listener: &Listener| {
			// (Each as though it were another block, not kept.)
			let mut wholes = listener.served.wholes.lock().unwrap();
			wholes[super::Kind::Block as usize].clear();
		};
		// (Addresses that are no host's: nothing is sent to them.)
		let at = |host: u8| SocketAddr::from(([192, 0, 2, host], 3737));
		let honest = at(250);
		let mut reachable = vec![(honest, [5; 16])];
		reachable.extend((1..=HOSTS).map(|host| (at(host), [6; 16])));
		// The block can be read, for a host that asks for a part that it
		// has: and the part waits to be sent.
		let mut request = Request::new(0, honest, 0);
		let first = [(0, 1)];
		listener.parts(&shared, &reachable, honest, (&id, 1, &first), &mut request);
		assert_eq!(request.sent[0].kind, Some("PART"));
		assert!(listener.served.get(&id).is_some(), "not read at all");
		assert_eq!(waiting(&listener), 1);
		forget(&listener);
		// The hosts, each short of what one may have read by a byte.
		let now = time::now();
		for host in 1..=HOSTS {
			listener
				.served
				.read(&at(host), READ_BURST as usize - 1, now);
		}
		let past = [(60_000, 1)];
		let mut read = 0;
		for host in 1..=HOSTS {
			let mut request = Request::new(0, at(host), 0);
			let asked = (&id, u64::from(host) << 16, &past[..]);
			listener.parts(&shared, &reachable, at(host), asked, &mut request);
			// Nothing is sent of it, and nothing waits.
			assert_eq!(request.sent[0].kind, None);
			read += usize::from(listener.served.get(&id).is_some());
			forget(&listener);
		}
		assert_eq!(waiting(&listener), 1);
		assert!(
			read <= serve::DEFAULT_AT_ONCE,
			"the block was read for {} of {} hosts that were sent nothing, \
			 each of which had {} bytes read for it of late",
			read,
			HOSTS,
			READ_BURST - 1
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_reads_for_one_part_of_each_not_set_by_hosts() {
		// As many hosts again, and no asking past the end of anything:
		// each asks for one part, the first, of a block of many parts that
		// is not kept. The part is there and waits to be sent, so each
		// asking is answered: and the node's pace holds none of them, to
		// which a part each is nothing. Yet the whole block is read and
		// hashed for each, to give it one part in a score. They are of
		// thirty networks, eight of each, as a node lets them come: so
		// nothing that is counted by the host, or by the network, holds
		// them. What the node reads and does not send is not to be set by
		// how many hosts ask, whether or not there is such a part as they
		// ask for.
		use crate::serve::{self, Serve};
		const HOSTS: u8 = 240;
		let (dir, mut listener, _) =
			listening("server_reads_for_one_part_of_each_not_set_by_hosts", false);
		let shared = listener.chain.clone().unwrap();
		// A block that pays its miner in many outputs: of many parts.
		let id = {
			let mut guard = chained(&shared);
			let chain = &mut guard.chain;
			let began = time::now() / 1000;
			let given = chain::subsidy(chain.height() + 1);
			let output = |amount: u64| Output {
				key: [1; 32],
				amount,
				memo: [0; MEMO],
			};
			let mut outputs: Vec<Output> = (0..399).map(|_| output(1)).collect();
			outputs.push(output(given - 399));
			let reward = Transaction {
				inputs: Vec::new(),
				outputs,
				operations: Vec::new(),
				..Transaction::default()
			};
			let mut block = chain.build(vec![reward], began, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain.take_header(&block.header, began).unwrap();
			assert_eq!(chain.take_body(&id, block.body.clone()), Ok(true));
			id
		};
		let queue = (serve::DEFAULT_QUEUE, serve::DEFAULT_QUEUE_EACH);
		let serve = Serve::new(serve::DEFAULT_RATE, queue, serve::DEFAULT_AT_ONCE);
		let serve = Mutex::new(serve);
		listener.serving = Some(Arc::new(super::Serving { serve }));
		let forget = |listener: &Listener| {
			// (Each as though it were another block, not kept.)
			let mut wholes = listener.served.wholes.lock().unwrap();
			wholes[super::Kind::Block as usize].clear();
		};
		// (Addresses that nothing is sent to: all that is sent waits.)
		let at = |host: u8| SocketAddr::from(([20 + host / 8, 1, 0, 1 + host % 8], 3737));
		let honest = SocketAddr::from(([192, 0, 2, 250], 3737));
		let mut reachable = vec![(honest, [5; 16])];
		reachable.extend((0..HOSTS).map(|host| (at(host), [6; 16])));
		// The block is read for a host that had nothing read for it, and
		// is of many parts.
		let first = [(0, 1)];
		let mut request = Request::new(0, honest, 0);
		listener.parts(&shared, &reachable, honest, (&id, 1, &first), &mut request);
		assert_eq!(request.sent[0].kind, Some("PART"));
		let (_, bytes) = listener.served.get(&id).expect("not read at all");
		let parts = message::parts(bytes.len() as u32);
		assert!(parts >= 16, "a block of {} parts", parts);
		forget(&listener);
		// The hosts, each short of what one may have read by a byte.
		let now = time::now();
		for host in 0..HOSTS {
			listener
				.served
				.read(&at(host), READ_BURST as usize - 1, now);
		}
		let mut read = 0;
		for host in 0..HOSTS {
			let mut request = Request::new(0, at(host), 0);
			let asked = (&id, u64::from(host + 1) << 16, &first[..]);
			listener.parts(&shared, &reachable, at(host), asked, &mut request);
			read += usize::from(listener.served.get(&id).is_some());
			forget(&listener);
		}
		assert!(
			read <= serve::DEFAULT_AT_ONCE,
			"a block of {} parts was read for {} of {} hosts of {} networks, to send each \
			 one part of it, each of which had {} bytes read for it of late",
			parts,
			read,
			HOSTS,
			HOSTS / 8,
			READ_BURST - 1
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_state_made_for_nothing_not_set_by_hosts() {
		// Nor is it of blocks alone. As many hosts ask for a part past the
		// end of the roots of the state as it was after a block, which are
		// not kept: and how long those are, or any piece of the state, is
		// known of nothing before they are made, so that no such asking is
		// found out by the length of what it asks of. Each is sent nothing,
		// nothing waits, and the node's pace holds none of them. What is
		// made for nothing is not to be set by how many hosts ask.
		use crate::serve::{self, Serve};
		const HOSTS: u8 = 240;
		let (dir, mut listener, _) =
			listening("server_state_made_for_nothing_not_set_by_hosts", false);
		let shared = listener.chain.clone().unwrap();
		let first = chained(&shared).chain.at(0).unwrap();
		let store = Store::open(&dir.join("other")).unwrap();
		fs::create_dir_all(dir.join("kept")).unwrap();
		let kept = state_in(&dir.join("kept"), first);
		let (updates, written) = updates(100);
		written.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		listener.updates = updates;
		let queue = (serve::DEFAULT_QUEUE, serve::DEFAULT_QUEUE_EACH);
		let serve = Serve::new(serve::DEFAULT_RATE, queue, serve::DEFAULT_AT_ONCE);
		let serve = Mutex::new(serve);
		listener.serving = Some(Arc::new(super::Serving { serve }));
		let waiting = |listener: &Listener| {
			let serving = listener.serving.as_ref().unwrap();
			serving.serve.lock().unwrap().waiting().0
		};
		let forget = |listener: &Listener| {
			// (Each as though it were another piece, not kept.)
			let mut wholes = listener.served.wholes.lock().unwrap();
			wholes[super::Kind::Other as usize].clear();
		};
		let at = |host: u8| SocketAddr::from(([20 + host / 8, 1, 0, 1 + host % 8], 3737));
		let honest = SocketAddr::from(([192, 0, 2, 250], 3737));
		let mut reachable = vec![(honest, [5; 16])];
		reachable.extend((0..HOSTS).map(|host| (at(host), [6; 16])));
		let id = sync::state_id(&first);
		// The roots are made, for a host that asks for a part that they
		// have: and the part waits to be sent.
		let runs = [(0, 1)];
		let mut request = Request::new(0, honest, 0);
		let asks = (&first, crate::message::ROOTS, 1, &runs[..]);
		listener.state(&shared, &reachable, honest, asks, &mut request);
		assert!(listener.served.get(&id).is_some(), "not made at all");
		assert_eq!(waiting(&listener), 1);
		forget(&listener);
		// The hosts, each short of what one may have read by a byte.
		let now = time::now();
		for host in 0..HOSTS {
			listener
				.served
				.read(&at(host), READ_BURST as usize - 1, now);
		}
		let past = [(60_000, 1)];
		let mut made = 0;
		for host in 0..HOSTS {
			let mut request = Request::new(0, at(host), 0);
			let tag = u64::from(host + 1) << 16;
			let asks = (&first, crate::message::ROOTS, tag, &past[..]);
			listener.state(&shared, &reachable, at(host), asks, &mut request);
			// Nothing is sent of it, and nothing waits.
			assert_eq!(request.sent[0].kind, None);
			made += usize::from(listener.served.get(&id).is_some());
			forget(&listener);
		}
		assert_eq!(waiting(&listener), 1);
		assert!(
			made <= serve::DEFAULT_AT_ONCE,
			"the roots of the state were made for {} of {} hosts that were sent nothing, \
			 each of which had {} bytes read for it of late",
			made,
			HOSTS,
			READ_BURST - 1
		);
		drop((store, kept));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_store_not_looked_in_for_every_asking_of_what_is_not_had() {
		// A peer asks for parts of what the node has not, an id that is of
		// nothing, and of another each time. The node cannot know that it
		// has none without looking: in what it has in mind, and then in
		// the store, where the blocks are that it keeps, and that with the
		// chain held, which every other thread then waits for. Nothing is
		// found, nothing is sent, and so nothing waits and the node's pace
		// does not hold the peer: nor is anything counted against its
		// host as read, there being no bytes to count. So one host has the
		// store looked in as often as it sends a datagram, without end.
		// It is not to: of many such askings, one after another, by a host
		// that has room for a few pieces' worth of reading and no more,
		// not one in two is looked for.
		use std::sync::Weak;
		use std::sync::atomic::AtomicUsize;
		/// A store that has nothing: and counts how often it is looked
		/// in for a block, and how often of those the chain was held.
		struct Looked {
			chain: Weak<Mutex<Chained>>,
			looks: AtomicUsize,
			held: AtomicUsize,
		}
		impl chain::Blocks for Looked {
			fn block(&self, _: &Digest) -> Option<Vec<u8>> {
				None
			}
			fn has(&self, _: &Digest) -> bool {
				self.looks.fetch_add(1, Ordering::SeqCst);
				if let Some(chain) = self.chain.upgrade() {
					let held = chain.try_lock().is_err();
					self.held.fetch_add(usize::from(held), Ordering::SeqCst);
				}
				false
			}
			fn leaves(&self, _: &Digest) -> Option<auxiliary::Leaves> {
				None
			}
			fn consensus_file(&self, _: &Digest) -> Option<Vec<u8>> {
				None
			}
			fn has_consensus_file(&self, _: &Digest) -> bool {
				false
			}
		}
		const ASKS: usize = 20_000;
		let (dir, mut listener, _) =
			listening("server_store_not_looked_in_for_every_asking", false);
		let shared = listener.chain.clone().unwrap();
		let store = Arc::new(Looked {
			chain: Arc::downgrade(&shared),
			looks: AtomicUsize::new(0),
			held: AtomicUsize::new(0),
		});
		chained(&shared).chain.reread(store.clone());
		store.looks.store(0, Ordering::SeqCst);
		store.held.store(0, Ordering::SeqCst);
		let from = SocketAddr::from(([192, 0, 2, 1], 3737));
		let reachable = [(from, [5; 16])];
		// The host had nearly all read for it that one may: so that what
		// it is let have is not lost in what a host may have at once.
		let room = 8 * super::PIECE_LEAST as u64;
		listener
			.served
			.read(&from, (READ_BURST - room) as usize, time::now());
		let runs = [(0, 1)];
		for n in 0..ASKS {
			let mut id = [0xab; 32];
			id[..8].copy_from_slice(&(n as u64).to_le_bytes());
			let mut request = Request::new(0, from, 0);
			listener.parts(&shared, &reachable, from, (&id, 1, &runs), &mut request);
			assert_eq!(request.sent[0].kind, None);
		}
		let (looks, held) = (
			store.looks.load(Ordering::SeqCst),
			store.held.load(Ordering::SeqCst),
		);
		assert!(
			2 * looks <= ASKS,
			"one host asked {} times for what the node has not, and the store was looked in \
			 {} times, {} of them with the chain held: nothing was sent, and the host may \
			 still have read for it: {}",
			ASKS,
			looks,
			held,
			listener.served.may_read(&from, time::now())
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_small_block_read_for_nothing_counted_as_no_less_than_a_piece() {
		// A block is found with the chain held, read, and hashed, however
		// few bytes it has: as a piece of the state is made, which is
		// counted as so many bytes at the least for that. A small block,
		// as every block of a chain with few payments is, is counted as
		// its few bytes and no more. So one host that asks for a part past
		// the end of block after block, and is sent nothing, has a score
		// of them read where it would have one piece made: and that many
		// times a second, of one address, with nothing waiting to be sent.
		// It is to have no more blocks read for nothing than pieces made.
		let (dir, mut listener, block) = listening("server_small_block_read_for_nothing", false);
		let shared = listener.chain.clone().unwrap();
		let from = SocketAddr::from(([192, 0, 2, 1], 3737));
		let reachable = [(from, [5; 16])];
		let id = block.header.id();
		// The host had nearly all read for it that one may, but for a few
		// pieces' worth: so that what it is let have is not lost in how
		// long this takes.
		let room = 8 * super::PIECE_LEAST as u64;
		let began = (Instant::now(), time::now());
		listener
			.served
			.read(&from, (READ_BURST - room) as usize, began.1);
		let past = [(60_000, 1)];
		let asks = 20_000;
		let (mut read, mut length) = (0u64, 0);
		for _ in 0..asks {
			// (Each as though it were another block, not kept.)
			let mut wholes = listener.served.wholes.lock().unwrap();
			wholes[super::Kind::Block as usize].clear();
			drop(wholes);
			let mut request = Request::new(0, from, 0);
			listener.parts(&shared, &reachable, from, (&id, 1, &past), &mut request);
			assert_eq!(request.sent[0].kind, None);
			if let Some((_, bytes)) = listener.served.get(&id) {
				(read, length) = (read + 1, bytes.len());
			}
		}
		// As many as it would have pieces made, each sent nothing of: the
		// room it had, and what the rate made up while it asked.
		let ms = began.0.elapsed().as_millis() as u64 + 1;
		let pieces = (room + super::READ_RATE * ms / 1000) / super::PIECE_LEAST as u64 + 1;
		assert!(
			read <= pieces,
			"a block of {} bytes was read {} times in {} ms for one host that was sent nothing, \
			 which would have had {} pieces of the state made",
			length,
			read,
			ms,
			pieces
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn server_parts_let_go_of_unsent_make_up_for_no_reading() {
		// What waits to be sent to a host makes up for what was read for
		// it, as what is sent does: it will be sent. But where as many
		// jobs wait as may, the last job of the host with the most is let
		// go of for a host that has fewer, and is never sent: and what it
		// made up for stays made up for. So a host that may have no more
		// read, with another that asks for a part time after time, has its
		// parts wait, be let go of, and wait again, and each time they make
		// up for as much again. Here it had sixty-four megabytes more read
		// for it than a host may, with nothing sent: it is sent a part each
		// time, a hundred and some in all, and never has more waiting than
		// three askings' worth. It is not to be let have more read for
		// that: else what a host has read is held by nothing, nor is what
		// the node reads in all, where that is made up for in the same way.
		use crate::serve::{self, Serve};
		let (dir, mut listener, _) = listening("server_parts_let_go_of_unsent", false);
		let shared = listener.chain.clone().unwrap();
		let much = SocketAddr::from(([192, 0, 2, 1], 3737));
		let other = SocketAddr::from(([192, 0, 2, 2], 3737));
		let reachable = [(much, [5; 16]), (other, [6; 16])];
		// Something that is kept, of as many parts as are asked for at
		// once: so nothing is read for any asking here.
		let id = [7; 32];
		let parts = message::MAX_ASKED_PARTS;
		let length = usize::from(parts) * message::PART_LEN;
		listener
			.served
			.put(id, vec![3; length], listener.served.forgotten());
		// The node's pace, with room for three jobs in all: two hosts are
		// served at once, a part of each in turn.
		let serve = Mutex::new(Serve::new(serve::DEFAULT_RATE, (3, 3), 2));
		listener.serving = Some(Arc::new(super::Serving { serve }));
		let over = 64 << 20;
		listener
			.served
			.read(&much, READ_BURST as usize + over, time::now());
		assert!(!listener.served.may_read(&much, time::now()));
		// (Each asking a fetch of its own, as its tag says.)
		let mut tag = 0u64;
		let mut asks = |listener: &mut Listener, from: SocketAddr, runs: &[message::Run]| {
			tag += 1 << 16;
			let mut request = Request::new(0, from, 0);
			listener.parts(&shared, &reachable, from, (&id, tag, runs), &mut request);
		};
		let all = [(0, parts)];
		for _ in 0..3 {
			asks(&mut listener, much, &all);
		}
		let (mut sent, mut waited, mut now) = (0, 0, 1_000_000);
		for _ in 0..120 {
			// The other asks for a part: the last job of the first is let
			// go of for it. Then a part goes to each, as the pace has it:
			// and there is room for the first to ask for as much again.
			asks(&mut listener, other, &[(0, 1)]);
			{
				let serving = listener.serving.as_ref().unwrap();
				let mut serve = serving.serve.lock().unwrap();
				for _ in 0..2 {
					now += 1000;
					if let Some((to, _)) = serve.next(now) {
						sent += usize::from(to == much);
					}
				}
			}
			asks(&mut listener, much, &all);
			let serving = listener.serving.as_ref().unwrap();
			waited = waited.max(serving.serve.lock().unwrap().waiting().0);
		}
		assert!(
			!listener.served.may_read(&much, time::now()),
			"a host that had {} bytes more read for it than one may, and none of them sent, \
			 was then sent {} parts, and had {} waiting at the most ({} bytes in all): and it \
			 may have more read, for the parts that were let go of unsent",
			over,
			sent,
			waited,
			(sent + waited) * message::PART_LEN
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_state_spares_blocks() {
		// A block that was read for a peer is kept, to be given to the
		// next that asks, however many pieces of the state another peer
		// has had made since: the pieces are many and small, and are
		// not to push out what is long to read. Here the pieces that were
		// asked for before are put by hand, the state having few.
		let (dir, mut listener, block) = listening("server_state_spares_blocks", false);
		let shared = listener.chain.clone().unwrap();
		let first = chained(&shared).chain.at(0).unwrap();
		let store = Store::open(&dir.join("other")).unwrap();
		fs::create_dir_all(dir.join("kept")).unwrap();
		let kept = state_in(&dir.join("kept"), first);
		let (updates, queue) = updates(100);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		listener.updates = updates;
		let (honest, other) = (
			UdpSocket::bind("127.0.0.1:0").unwrap(),
			UdpSocket::bind("127.0.0.1:0").unwrap(),
		);
		let (honest, other) = (honest.local_addr().unwrap(), other.local_addr().unwrap());
		let reachable = [(honest, [5; 16]), (other, [6; 16])];
		let runs = [(0, 1)];
		// The block, as an honest peer has it read.
		let id = block.header.id();
		let mut request = Request::new(0, honest, 0);
		listener.parts(&shared, &reachable, honest, (&id, 1, &runs), &mut request);
		assert!(listener.served.get(&id).is_some(), "not read at all");
		// Then the other has as many pieces made as are kept, and one more.
		for piece in 0..sync::STATES_SERVED as u32 - 1 {
			let piece_id = sync::piece_id(&first, 1000 + piece);
			listener
				.served
				.put(piece_id, vec![0; 100], listener.served.forgotten());
		}
		let mut request = Request::new(0, other, 0);
		let asks = (&first, crate::message::ROOTS, 1, &runs[..]);
		listener.state(&shared, &reachable, other, asks, &mut request);
		assert!(
			listener.served.get(&sync::state_id(&first)).is_some(),
			"roots not made"
		);
		assert!(
			listener.served.get(&id).is_some(),
			"block pushed out by pieces"
		);
		drop((store, kept));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_parts_small_spare_blocks() {
		// Nor do the small things of the pool push out a block that was
		// read: a peer that asks for one part of each of many of them,
		// each a datagram, has little read for it by the count of bytes,
		// and would else have the node read every block again for every
		// other peer that asks.
		let (dir, mut listener, block) = listening("server_parts_small_spare_blocks", false);
		let shared = listener.chain.clone().unwrap();
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let signature = secret.sign(0, &[0; 32]);
		let amount = 100 * COIN;
		let mut pooled = Vec::new();
		{
			let mut guard = chained(&shared);
			for position in 0..sync::STATES_SERVED as u64 {
				let transaction = Transaction {
					inputs: vec![Input {
						key,
						amount,
						position: 100 + position,
						signature: signature.clone(),
					}],
					outputs: Vec::new(),
					..Transaction::default()
				};
				let id = guard
					.pool
					.take_checked(transaction, time::now() / 1000)
					.unwrap();
				pooled.push(id);
			}
		}
		let (honest, other) = (
			UdpSocket::bind("127.0.0.1:0").unwrap(),
			UdpSocket::bind("127.0.0.1:0").unwrap(),
		);
		let (honest, other) = (honest.local_addr().unwrap(), other.local_addr().unwrap());
		let reachable = [(honest, [5; 16]), (other, [6; 16])];
		let runs = [(0, 1)];
		let id = block.header.id();
		let mut request = Request::new(0, honest, 0);
		listener.parts(&shared, &reachable, honest, (&id, 1, &runs), &mut request);
		assert!(listener.served.get(&id).is_some(), "not read at all");
		// The other asks for each of the pool's: all are given it.
		for pooled in &pooled {
			let mut request = Request::new(0, other, 0);
			listener.parts(&shared, &reachable, other, (pooled, 1, &runs), &mut request);
			assert_eq!(request.sent[0].kind, Some("PART"));
		}
		assert!(listener.served.may_read(&other, time::now()));
		assert!(
			listener.served.get(&id).is_some(),
			"block pushed out by the pool's"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_withheld_not_given_by_id() {
		// In onion mode the wallet's own transaction is told of to none of
		// the node's peers: it is given along a way to a relay, which tells
		// of it as its own, so that nobody learns from where it was first
		// had whose it is. Nor is it given to a peer that asks for it by
		// its id meanwhile: the relay that was given it knows the id, and
		// so does whoever the relay says it to, and the one node that
		// answers with its bytes is the node of whoever pays.
		let (dir, mut listener, block) = listening("server_withheld_not_given_by_id", false);
		let shared = listener.chain.clone().unwrap();
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		// The relays of onion mode are in force, and a block pays the key.
		let (given, position) = {
			let mut guard = chained(&shared);
			let relay = |at: u8| crate::address::encode(&[at; 32]);
			let text = format!(
				"mode onion\nrelay {} 10.0.0.2:3737\nrelay {} 10.0.0.3:3737\n\
				 relay {} 10.0.0.4:3737\n",
				relay(2),
				relay(3),
				relay(4)
			);
			guard.consensus.force(text.as_bytes());
			assert!(guard.by_ways());
			let chain = &mut guard.chain;
			let time = time::now() / 1000;
			let given = chain::subsidy(chain.height() + 1);
			let reward = Transaction {
				inputs: Vec::new(),
				outputs: vec![Output {
					key: key.hash(),
					amount: given,
					memo: [0; MEMO],
				}],
				operations: Vec::new(),
				..Transaction::default()
			};
			let mut paying = chain.build(vec![reward], time, [0; 32]).unwrap();
			assert!(chain.mine(&mut paying.header, 0, 1 << 20));
			let id = chain.take_header(&paying.header, time).unwrap();
			assert_eq!(chain.take_body(&id, paying.body.clone()), Ok(true));
			let position = u64::from(chain.height()) - 1;
			let paid = chain.outputs().record(position).unwrap();
			assert_eq!(paid.commitment, commitment(&key.hash(), given));
			(given, position)
		};
		// The wallet's transaction, which spends it: taken, and given to a
		// relay to tell of.
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), position)], &[]);
		let transaction = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position,
				signature: secret.sign(0, &id),
			}],
			outputs: Vec::new(),
			..Transaction::default()
		};
		let id = transaction.id();
		assert_eq!(listener.submit(transaction), Ok(id));
		assert!(
			chained(&shared).publishing.contains_key(&id),
			"given to no relay"
		);
		// A peer asks for parts: of a block, which it is given, and then of
		// that transaction, by its id.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = sender.local_addr().unwrap();
		let reachable = [(from, [5; 16])];
		let asked = |listener: &mut Listener, id: &Digest| {
			let mut request = Request::new(0, from, 0);
			let runs = [(0, 1)];
			listener.parts(&shared, &reachable, from, (id, 1, &runs), &mut request);
			request.sent[0].kind
		};
		assert_eq!(asked(&mut listener, &block.header.id()), Some("PART"));
		assert_eq!(
			asked(&mut listener, &id),
			None,
			"a transaction that is withheld for a relay to tell of was given to a peer that asked for it by its id"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	/// A node in onion mode whose wallet's transaction was given to a
	/// relay to tell of, and which no relay has yet said that it took:
	/// its directory, its listener, that transaction, and another, of
	/// another key, which holds as well and which the node has not.
	fn withholding(test: &str) -> (PathBuf, Listener, [Transaction; 2]) {
		withholding_named(test, None)
	}

	/// The same, where `named` is a name's record: the block that pays
	/// the two keys commits to it, the wallet's transaction reveals it,
	/// and the other, which pays less, is a copy of that reveal in a
	/// transaction of someone else's.
	fn withholding_named(
		test: &str,
		named: Option<Record>,
	) -> (PathBuf, Listener, [Transaction; 2]) {
		let salt = [8; 32];
		let (dir, mut listener, _) = listening(test, false);
		let shared = listener.chain.clone().unwrap();
		let secrets = [5u8, 6].map(|seed| Secret::new(&[seed; 32], PLAIN));
		let keys = [secrets[0].public(), secrets[1].public()];
		// The relays of onion mode are in force, and a block pays the two
		// keys.
		let (amounts, position) = {
			let mut guard = chained(&shared);
			let relay = |at: u8| crate::address::encode(&[at; 32]);
			let text = format!(
				"mode onion\nrelay {} 10.0.0.2:3737\nrelay {} 10.0.0.3:3737\n\
				 relay {} 10.0.0.4:3737\n",
				relay(2),
				relay(3),
				relay(4)
			);
			guard.consensus.force(text.as_bytes());
			assert!(guard.by_ways());
			let chain = &mut guard.chain;
			let time = time::now() / 1000;
			let given = chain::subsidy(chain.height() + 1);
			let amounts = [given / 2, given - given / 2];
			let paid = |at: usize| Output {
				key: keys[at].hash(),
				amount: amounts[at],
				memo: [0; MEMO],
			};
			let commit = |record: &Record| Op::Commit {
				commit: record.commit(&salt),
				memo: [0; MEMO],
			};
			let reward = Transaction {
				inputs: Vec::new(),
				outputs: vec![paid(0), paid(1)],
				operations: named.iter().map(commit).collect(),
				..Transaction::default()
			};
			let mut paying = chain.build(vec![reward], time, [0; 32]).unwrap();
			assert!(chain.mine(&mut paying.header, 0, 1 << 20));
			let id = chain.take_header(&paying.header, time).unwrap();
			assert_eq!(chain.take_body(&id, paying.body.clone()), Ok(true));
			let position = u64::from(chain.height()) - 1;
			for at in 0..2 {
				let paid = chain.outputs().record(position + at as u64).unwrap();
				assert_eq!(paid.commitment, commitment(&keys[at].hash(), amounts[at]));
			}
			// (And as many blocks on as a name may be revealed after its
			// commitment, which is the output after the two.)
			if let Some(record) = &named {
				let made = chain.outputs().record(position + 2).unwrap();
				assert_eq!((made.commitment, made.amount), (record.commit(&salt), 0));
				for later in 1..REVEAL_FROM {
					grown(chain, time + u64::from(later));
				}
			}
			(amounts, position)
		};
		// Each key's is spent whole by a transaction of its own: which
		// reveals the name, if there is one, the second making an output
		// of half of what it spends, and so paying less.
		let spend = |at: usize| {
			let (key, amount, position) = (keys[at], amounts[at], position + at as u64);
			let reveal = |record: &Record| Op::Reveal {
				record: *record,
				salt,
				position: position + 2 - at as u64,
			};
			let operations: Vec<Op> = named.iter().map(reveal).collect();
			let outputs = match (&named, at) {
				(Some(_), 1) => vec![Output {
					key: key.hash(),
					amount: amount / 2,
					memo: [0; MEMO],
				}],
				_ => Vec::new(),
			};
			let spent = [(commitment(&key.hash(), amount), position)];
			let id = Transaction::id_with(&spent, &outputs, &operations);
			Transaction {
				inputs: vec![Input {
					key,
					amount,
					position,
					signature: secrets[at].sign(0, &id),
				}],
				outputs,
				operations,
				..Transaction::default()
			}
		};
		// The wallet's: taken, and given to a relay to tell of.
		let (withheld, other) = (spend(0), spend(1));
		let id = withheld.id();
		assert_eq!(listener.submit(withheld.clone()), Ok(id));
		assert!(
			chained(&shared).publishing.contains_key(&id),
			"given to no relay"
		);
		(dir, listener, [withheld, other])
	}

	/// What has come to `socket` and was not read: all of it.
	fn heard(socket: &UdpSocket) -> Vec<Message> {
		let mut datagram = [0u8; 1500];
		let mut all = Vec::new();
		while let Ok((len, _)) = socket.recv_from(&mut datagram) {
			all.extend(Message::decode(&datagram[..len]));
		}
		all
	}

	/// A peer of `listener`'s that has just come to be one, and that
	/// `id` tells from another: its socket, where it is, the cookie that
	/// it echoes to the node, and what the node told it as it came.
	fn peered(
		listener: &mut Listener,
		id: u8,
	) -> (UdpSocket, SocketAddr, message::Cookie, Vec<Message>) {
		let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
		socket
			.set_read_timeout(Some(Duration::from_millis(250)))
			.unwrap();
		let from = socket.local_addr().unwrap();
		let Message::Hello { cookie, .. } = listener.peers.hello(&from, time::now()) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [id; 32],
			echo: cookie,
			cookie: [id; 16],
		};
		listener.take(&mut Request::new(0, from, 0), &ack.encode());
		let told = heard(&socket);
		let ours = told.iter().find_map(|message| match message {
			Message::GetPeers { cookie, .. } => Some(*cookie),
			_ => None,
		});
		(socket, from, ours.expect("a GET_PEERS"), told)
	}

	/// The peer at `from` tells `listener` of `transaction`, and gives it
	/// every part of it that the node then asks for: whether it was
	/// asked for any.
	fn told_and_given(
		listener: &mut Listener,
		(socket, from, ours): (&UdpSocket, SocketAddr, message::Cookie),
		transaction: &Transaction,
	) -> bool {
		let id = transaction.id();
		let bytes = body::encode(std::slice::from_ref(transaction));
		let have = Message::Have {
			echo: ours,
			ids: vec![id],
		};
		listener.take(&mut Request::new(0, from, 0), &have.encode());
		let mut asked = false;
		for _ in 0..8 {
			let mut given = sync::Outcome::default();
			for message in heard(socket) {
				if let Message::GetParts {
					id: of, tag, runs, ..
				} = message
					&& of == id
				{
					let of = (tag, sync::check_of(&bytes));
					sync::parts_of(&mut given, (from, ours), of, &bytes, &runs);
				}
			}
			if given.send.is_empty() {
				break;
			}
			asked = true;
			for (_, part) in &given.send {
				listener.take(&mut Request::new(0, from, 0), &part.encode());
			}
		}
		asked
	}

	/// Whether any of `told` tells of the transaction `id`.
	fn tells_of(told: &[Message], id: &Digest) -> bool {
		let has =
			|message: &Message| matches!(message, Message::Have { ids, .. } if ids.contains(id));
		told.iter().any(has)
	}

	/// What the peer at `from` is sent when it asks `listener` for the
	/// first part of what is known by `id`.
	fn asked_of(listener: &mut Listener, from: SocketAddr, id: &Digest) -> Option<&'static str> {
		let shared = listener.chain.clone().unwrap();
		let reachable = listener.peers.reachable();
		let mut request = Request::new(0, from, 0);
		let runs = [(0, 1)];
		listener.parts(&shared, &reachable, from, (id, 1, &runs), &mut request);
		request.sent[0].kind
	}

	#[test]
	fn server_withheld_not_had_of_this_node_when_relay_took_it_and_told_none() {
		// The relay that was given the wallet's transaction says that it
		// took it, and tells nobody of it: which costs it nothing. This
		// node is then no more to be the first that anyone has it from
		// than it was before the relay answered: until a peer has told
		// of it, nobody but that relay and this node has it. So a peer
		// that comes is not told of it, and one that asks for it by its
		// id is given nothing: else the relay need only say that it took
		// it, and ask.
		let name = "server_withheld_not_had_of_this_node_when_relay_took_it_and_told_none";
		let (dir, mut listener, [withheld, _]) = withholding(name);
		let shared = listener.chain.clone().unwrap();
		let id = withheld.id();
		listener.published(&shared, &id, true);
		listener.tick(time::now());
		let (_socket, from, _, greeted) = peered(&mut listener, 9);
		let block = chained(&shared).chain.best();
		assert_eq!(asked_of(&mut listener, from, &block), Some("PART"));
		assert!(
			!tells_of(&greeted, &id),
			"a relay said that it took the wallet's transaction, and no peer has told of it: this node tells a peer that comes of it, the first to"
		);
		assert_eq!(
			asked_of(&mut listener, from, &id),
			None,
			"a relay said that it took the wallet's transaction, and no peer has told of it: this node gives it to a peer that asks for it by its id"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_withheld_not_had_of_this_node_when_no_relay_took_it() {
		// No relay says that it took the wallet's transaction: each that
		// is given it is waited for, and then it is given up, and the
		// log says that it is told of by nobody. So it is to be: a peer
		// that comes after is not told of it by this node, which alone
		// has it, and one that asks for it by its id is given nothing.
		// (Relays that will not take it, or that keep quiet, are all
		// that it takes.)
		let name = "server_withheld_not_had_of_this_node_when_no_relay_took_it";
		let (dir, mut listener, [withheld, _]) = withholding(name);
		let shared = listener.chain.clone().unwrap();
		let id = withheld.id();
		let now = time::now();
		for waited in 1..=u64::from(super::PUBLISH_TRIES) + 1 {
			listener.tick(now + waited * (super::PUBLISH_WAIT + 1000));
		}
		let (_socket, from, _, greeted) = peered(&mut listener, 9);
		let block = chained(&shared).chain.best();
		assert_eq!(asked_of(&mut listener, from, &block), Some("PART"));
		assert!(
			!tells_of(&greeted, &id),
			"no relay took the wallet's transaction, which is said to be told of by nobody: this node tells a peer that comes of it, the first to"
		);
		assert_eq!(
			asked_of(&mut listener, from, &id),
			None,
			"no relay took the wallet's transaction, which is said to be told of by nobody: this node gives it to a peer that asks for it by its id"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_withheld_asked_for_of_a_peer_that_tells_of_it() {
		// A node that is told of a transaction that it has not asks
		// whoever told it for it. The node whose wallet gave one to a
		// relay to tell of has it: but is to ask as the others do, while
		// it is withheld. Else whoever knows its id, as that relay does,
		// tells each node of it, and the one that asks for nothing is
		// the node of whoever pays.
		let name = "server_withheld_asked_for_of_a_peer_that_tells_of_it";
		let (dir, mut listener, [withheld, other]) = withholding(name);
		let (socket, from, ours, _) = peered(&mut listener, 9);
		let peer = (&socket, from, ours);
		assert!(
			told_and_given(&mut listener, peer, &other),
			"what the node has not was not asked for"
		);
		assert!(
			told_and_given(&mut listener, peer, &withheld),
			"a peer told of the transaction that is withheld for a relay to tell of, and this node did not ask for it, as every node that has it not does"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_withheld_that_came_of_a_peer_is_told_of_as_any_other() {
		// A peer tells the node of the transaction that it withholds, and
		// gives it what it asks for. A node that had it not has it now,
		// and tells its other peers of it at once, as it does of the
		// other transaction here: and so is this node to, which has it
		// of a peer now as any node might. Were it to ask and then keep
		// quiet, one who is two peers of each node would tell by the one
		// and listen by the other: and the node that says nothing on is
		// the node of whoever pays.
		let name = "server_withheld_that_came_of_a_peer_is_told_of_as_any_other";
		let (dir, mut listener, [withheld, other]) = withholding(name);
		let (socket, from, ours, _) = peered(&mut listener, 9);
		let (listens, _, _, _) = peered(&mut listener, 10);
		let peer = (&socket, from, ours);
		told_and_given(&mut listener, peer, &other);
		assert!(
			tells_of(&heard(&listens), &other.id()),
			"what came of one peer was not told to the other"
		);
		told_and_given(&mut listener, peer, &withheld);
		assert!(
			tells_of(&heard(&listens), &withheld.id()),
			"the transaction that is withheld for a relay to tell of came of a peer, as it comes to every node, and this node alone did not tell its other peer of it"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_withheld_not_told_of_when_it_comes_back_to_the_pool() {
		// What the pool let go of, as the block that made what it spends
		// was taken back, comes back to it when that is there again: and
		// the peers are told of it again, as nobody else may have it
		// whole. But not of what is withheld for a relay to tell of, which
		// comes back as the other does: no peer has had it of anyone yet,
		// and this node would be the first to tell of it.
		let name = "server_withheld_not_told_of_when_it_comes_back_to_the_pool";
		let (dir, mut listener, [withheld, other]) = withholding(name);
		let shared = listener.chain.clone().unwrap();
		let (socket, _, _, _) = peered(&mut listener, 9);
		{
			// (The pool is gone through as when nothing of that block is
			// there: it lets go of both, and keeps them aside.)
			let mut guard = chained(&shared);
			let seconds = time::now() / 1000;
			let taken = guard.pool.take_checked(other.clone(), seconds);
			assert_eq!(taken, Ok(other.id()));
			let height = guard.chain.height();
			let gone = guard.pool.settle((&Outputs::new(), &Names::new()), height);
			assert!(gone.iter().any(|entry| entry.id == other.id()));
			assert!(guard.pool.is_empty() && guard.pool.shelved() > 0);
		}
		// The chain is where it was: and what was let go is in the pool
		// again.
		let reachable = listener.peers.reachable();
		listener.moved(&reachable, time::now());
		assert!(chained(&shared).pool.get(&other.id()).is_some());
		let told = heard(&socket);
		assert!(
			tells_of(&told, &other.id()),
			"what came back to the pool was not told of"
		);
		assert!(
			!tells_of(&told, &withheld.id()),
			"the transaction that is withheld for a relay to tell of came back to the pool, and this node told its peers of it, the first to"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_withheld_reveal_not_found_by_a_copy_of_it() {
		// The wallet's transaction reveals a name, and is given to a
		// relay to tell of. Whoever has it, as that relay has, may put
		// the reveal in a transaction of their own, which pays no more:
		// a pool that has not the wallet's takes the copy, and a pool
		// that has the wallet's refuses it for that one's sake. So the
		// copy is told of to every node, and each is then asked for it by
		// its id: the one that has it not is the node of whoever has the
		// name. While its own is withheld, the node is to take what a
		// peer gives it, tell of it and give it, as a node that has not
		// the wallet's does.
		let name = "server_withheld_reveal_not_found_by_a_copy_of_it";
		let record = Record {
			name: Name::new("alice").unwrap(),
			owner: [9; 32],
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let (dir, mut listener, [_, copy]) = withholding_named(name, Some(record));
		let shared = listener.chain.clone().unwrap();
		// (A pool that has nothing takes the copy.)
		{
			let guard = chained(&shared);
			let chain = &guard.chain;
			let state = (chain.outputs(), chain.names());
			let seconds = time::now() / 1000;
			let taken = Pool::new().take(copy.clone(), state, chain.height() + 1, seconds);
			assert_eq!(taken, Ok(copy.id()));
		}
		let (socket, from, ours, _) = peered(&mut listener, 9);
		let (listens, other, _, _) = peered(&mut listener, 10);
		assert!(
			told_and_given(&mut listener, (&socket, from, ours), &copy),
			"the copy was not asked for"
		);
		assert!(
			tells_of(&heard(&listens), &copy.id()),
			"a copy of the reveal that this node withholds came of a peer: every node that has not the wallet's takes it and tells of it, and this node alone did not"
		);
		assert_eq!(
			asked_of(&mut listener, other, &copy.id()),
			Some("PART"),
			"a copy of the reveal that this node withholds is given by every node that has not the wallet's, and this node alone gave nothing"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_sealed_by_ways_not_given_to_a_peer_that_asks() {
		// Onion mode: a wallet answers a slate that came down its way,
		// and its answer goes back along a way to the relay that the
		// slate came by. It is offered to no node, and none has need to
		// ask this node for it. But whoever the answer is sealed to has
		// its id, and so has that relay: and a peer that asks this node
		// for parts of it, by that id, is to be given nothing. Else
		// whoever paid asks every node there is, and the one that gives
		// it, and is no relay, is the node of the wallet that was paid.
		use crate::online::{Asked, Online, Out};
		use crate::routed::Ctx;
		use crate::slate::Slate;
		use crate::{mlkem, slhdsa};
		let (dir, mut listener, _) =
			listening("server_sealed_by_ways_not_given_to_a_peer_that_asks", false);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		// The relays of the file in force: the slate came by the first.
		let relay = |host: u8| SocketAddr::from(([10, 0, 0, host], 3737));
		let text: String = (2..5u8)
			.map(|host| {
				format!(
					"relay {} {}\n",
					crate::address::encode(&[host; 32]),
					relay(host)
				)
			})
			.collect();
		let text = format!("mode onion\n{}", text);
		let point = relay(2);
		let mut random = crate::server::chance;
		let mut online = Online::new(slhdsa::keygen(&[3; 32]), now, &mut random).unwrap();
		let slate = Slate::begun([1; 16], (5, 1), [2; 32], b"", b"");
		let asked = Asked {
			slate: slate.clone(),
			reply: mlkem::keygen(&[7; 64]).public_key().to_vec(),
			id: [9; 32],
			by: point,
		};
		let offer = online.answer(&asked, &slate, now, &mut random).unwrap();
		let Out::Offer(to, _, id, _) = offer else {
			panic!("not offered: {:?}", offer);
		};
		assert_eq!(to, point);
		{
			let mut guard = chained(&shared);
			guard.consensus.force(text.as_bytes());
			let relays = guard.onion_relays();
			assert!(relays.iter().any(|listed| listed.1 == point));
			// (As the node says what its wallet says: along a way, the
			// node that it is for being a relay of the file, and so to no
			// node as an offer, to be asked for.)
			let onion = |addr: &SocketAddr| relays.iter().find(|listed| listed.1 == *addr).copied();
			let listed = |addr: &SocketAddr| relays.iter().any(|listed| listed.1 == *addr);
			let values = |_: &Name| None;
			let mut ctx = Ctx {
				handshakes: None,
				listed: &listed,
				chance: &mut random,
			};
			let said = vec![offer];
			let (direct, _, _) =
				guard
					.routed
					.wallet(&mut online, said, (&onion, &values), &mut ctx, now);
			assert!(direct.is_empty(), "offered to a node: {:?}", direct);
			guard.online = Some(online);
		}
		// A peer that is none of the relays asks for it, by its id.
		let asker = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = asker.local_addr().unwrap();
		let reachable = [(from, [5; 16])];
		let runs = [(0, 1)];
		let mut request = Request::new(0, from, 0);
		listener.parts(&shared, &reachable, from, (&id, 1, &runs), &mut request);
		assert_eq!(
			request.sent[0].kind, None,
			"the wallet's sealed answer, which goes by a way, was given to a peer that asked for it by its id: so its node is found"
		);
		assert!(
			listener.served.get(&id).is_none(),
			"and it is kept, to be given to whoever asks later"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	/// Makes the socket `wire` a peer of the node that `listener` is a
	/// thread of, as one that the node was told of when it started, which
	/// is banned for nothing: the cookie that the node hears it by.
	fn peered_v38(listener: &mut Listener, wire: &UdpSocket) -> message::Cookie {
		let (at, own) = (
			wire.local_addr().unwrap(),
			listener.socket.local_addr().unwrap(),
		);
		listener.peers.seed(&[at]);
		let Message::Hello { cookie, .. } = listener.peers.hello(&at, time::now()) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [9; 32],
			echo: cookie,
			cookie: [5; 16],
		};
		listener.take(&mut Request::new(0, at, 0), &ack.encode());
		assert_eq!(listener.peers.len(), 1);
		let mut datagram = [0u8; 1500];
		loop {
			let (len, from) = wire.recv_from(&mut datagram).unwrap();
			if let Ok(Message::GetPeers { cookie, .. }) = Message::decode(&datagram[..len])
				&& from == own
			{
				return cookie;
			}
		}
	}

	/// Passes on what two nodes sent to the socket `wire`, which is a peer
	/// of both and stands for the way between them: each GET_PARTS and
	/// each PART, as it was sent, to the other, with the cookie of
	/// `cookies` that the other hears the socket by, until neither sends
	/// more. Which of the two sent each that was passed on, and what kind
	/// of message it was.
	fn passed(
		wire: &UdpSocket,
		nodes: (&mut Listener, &mut Listener),
		cookies: [message::Cookie; 2],
	) -> Vec<(usize, &'static str)> {
		let at = wire.local_addr().unwrap();
		let (first, second) = nodes;
		let of = [
			first.socket.local_addr().unwrap(),
			second.socket.local_addr().unwrap(),
		];
		let (mut went, mut datagram) = (Vec::new(), [0u8; 1500]);
		while let Ok((len, from)) = wire.recv_from(&mut datagram) {
			let Some(sender) = of.iter().position(|addr| *addr == from) else {
				continue;
			};
			let name = match Message::decode(&datagram[..len]) {
				Ok(message @ (Message::GetParts { .. } | Message::Part { .. })) => message.name(),
				_ => continue,
			};
			went.push((sender, name));
			// (The cookie is at the same place in every message of the
			// chain.)
			datagram[6..22].copy_from_slice(&cookies[1 - sender]);
			let to = match sender {
				0 => &mut *second,
				_ => &mut *first,
			};
			to.take(&mut Request::new(0, at, 0), &datagram[..len]);
		}
		went
	}

	/// A block more on the chain of the node of `shared`, whose miner
	/// votes in it for the consensus file of the hash `hash`: the node has
	/// its leaves, and so counts the vote.
	fn voted(shared: &Shared, hash: Digest) {
		let mut guard = chained(shared);
		let node = &mut *guard;
		let mut leaves = auxiliary::NONE;
		leaves[consensus::VOTE] = hash;
		let time = time::now() / 1000;
		let reward = Transaction {
			outputs: vec![Output {
				key: [1; 32],
				amount: chain::subsidy(node.chain.height() + 1),
				memo: [0; MEMO],
			}],
			..Transaction::default()
		};
		let root = auxiliary::root(&leaves);
		let mut block = node.chain.build(vec![reward], time, root).unwrap();
		assert!(node.chain.mine(&mut block.header, 0, 1 << 20));
		let id = node.chain.take_header(&block.header, time).unwrap();
		assert_eq!(node.chain.take_body(&id, block.body.clone()), Ok(true));
		node.aux.mined(&id, &leaves);
	}

	/// What goes between a node and its one peer in `seconds` seconds,
	/// the node doing each second what it does then, and the socket `wire`
	/// passing on what each sends of parts ([`passed`]): how many times the
	/// node asked the peer for parts, how many of those times the peer
	/// sent some, and how many parts it sent in all.
	fn had_of_peer(
		wire: &UdpSocket,
		(node, peer): (&mut Listener, &mut Listener),
		cookies: [message::Cookie; 2],
		seconds: u64,
	) -> (usize, usize, usize) {
		let start = time::now();
		let (mut asked, mut answered, mut parts) = (0, 0, 0);
		for second in 0..seconds {
			node.tick(start + second * 1000);
			let mut unanswered = false;
			for went in passed(wire, (&mut *node, &mut *peer), cookies) {
				match went {
					(0, "GET_PARTS") => (asked, unanswered) = (asked + 1, true),
					(1, "PART") => {
						answered += usize::from(std::mem::take(&mut unanswered));
						parts += 1;
					}
					_ => {}
				}
			}
		}
		(asked, answered, parts)
	}

	#[test]
	fn server_file_voted_by_the_id_of_a_block_not_had_of_a_peer_every_second() {
		// A miner votes for a consensus file by the id of a block of the
		// chain. A node that counts the vote asks a peer for the file of
		// that hash, and the peer, which is honest, sends the block that it
		// has by that id: which is no file of that hash, and is not held.
		// So the node wants it still: and it is not to ask for it again the
		// next second, and the next, and have a block sent it whole each
		// time, for as long as the vote is counted. Else one vote has every
		// node take a block a second of its peers for a day, and four
		// votes four, whether or not the peers are struck for it: and
		// their blocks wait behind those.
		let name = "server_file_voted_by_the_id_of_a_block";
		let (dir, mut node, _) = listening(name, false);
		let (other, mut peer, block) = listening(&format!("{}_peer", name), false);
		let wire = UdpSocket::bind("127.0.0.1:0").unwrap();
		wire.set_read_timeout(Some(PATIENCE)).unwrap();
		let cookies = [peered_v38(&mut node, &wire), peered_v38(&mut peer, &wire)];
		wire.set_read_timeout(Some(Duration::from_millis(20)))
			.unwrap();
		let hash = block.header.id();
		let long = {
			let guard = chained(peer.chain.as_ref().unwrap());
			let bytes = guard.chain.block(&hash).expect("the peer's block");
			assert!(bytes.len() <= consensus::MOST);
			bytes.len().div_ceil(message::PART_LEN)
		};
		voted(node.chain.as_ref().unwrap(), hash);
		const SECONDS: u64 = 20;
		let (asked, _, parts) = had_of_peer(&wire, (&mut node, &mut peer), cookies, SECONDS);
		let times = parts / long;
		assert!(
			4 * times as u64 <= SECONDS,
			"in {SECONDS} seconds the node asked a peer {asked} times for the file that a miner \
			 voted for by the id of a block, and was sent the block whole {times} times"
		);
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(&other);
	}

	#[test]
	fn server_file_voted_by_the_id_of_a_long_block_not_begun_of_a_peer_every_second() {
		// The same, the block being longer than a consensus file may be,
		// as a block of many outputs is. The node lets go of it at the
		// first part that comes, which says how long it is, and nobody is
		// struck: but the peer has by then read the block and sent as many
		// parts of it as are asked for at first. So that the thing came
		// whole and was no file is not all that is to be kept in mind of a
		// hash that is voted for: one that is too long to be a file is not
		// to be begun again every second either.
		let name = "server_file_voted_by_the_id_of_a_long_block";
		let (dir, mut node, _) = listening(name, false);
		let (other, mut peer, _) = listening(&format!("{}_peer", name), false);
		let wire = UdpSocket::bind("127.0.0.1:0").unwrap();
		wire.set_read_timeout(Some(PATIENCE)).unwrap();
		let cookies = [peered_v38(&mut node, &wire), peered_v38(&mut peer, &wire)];
		wire.set_read_timeout(Some(Duration::from_millis(20)))
			.unwrap();
		// A block of the peer's chain that makes a great many outputs.
		let hash = {
			let mut guard = chained(peer.chain.as_ref().unwrap());
			let chain = &mut guard.chain;
			let time = time::now() / 1000;
			const OUTPUTS: u64 = 20_000;
			let given = chain::subsidy(chain.height() + 1);
			let output = |at: u64| Output {
				key: [1; 32],
				amount: given / OUTPUTS + if at == 0 { given % OUTPUTS } else { 0 },
				memo: [0; MEMO],
			};
			let reward = Transaction {
				outputs: (0..OUTPUTS).map(output).collect(),
				..Transaction::default()
			};
			let mut block = chain.build(vec![reward], time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain.take_header(&block.header, time).unwrap();
			assert_eq!(chain.take_body(&id, block.body.clone()), Ok(true));
			let bytes = chain.block(&id).expect("the peer's block");
			assert!(bytes.len() > consensus::MOST && bytes.len() <= body::BLOCK_MOST);
			id
		};
		voted(node.chain.as_ref().unwrap(), hash);
		const SECONDS: u64 = 20;
		let (asked, answered, parts) = had_of_peer(&wire, (&mut node, &mut peer), cookies, SECONDS);
		assert!(
			4 * answered as u64 <= SECONDS,
			"in {SECONDS} seconds the node asked a peer {asked} times for the file that a miner \
			 voted for by the id of a block that is longer than any file, and the peer began to \
			 send it {answered} times, {parts} parts in all"
		);
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(&other);
	}

	#[test]
	fn server_file_voted_by_the_id_of_a_block_given_of_late_strikes_no_peer_that_gives_it() {
		// A miner votes for a consensus file by the id of a block, and a
		// node that counts the vote asks a peer for the file of that hash.
		// The peer is a node as it runs, and has given that block of late
		// to another that asked for it as a block, so that it keeps the
		// bytes by that id, to be given again to whoever asks for parts of
		// what is known by it. Whatever it gives to this node then, for
		// what it has by that id or for what it kept of it, it did as
		// every honest peer does: and is not to be struck for it.
		let name = "server_file_voted_by_the_id_of_a_block_given_of_late";
		let (dir, mut node, _) = listening(name, true);
		let (other, mut peer, block) = listening(&format!("{}_peer", name), false);
		let wire = UdpSocket::bind("127.0.0.1:0").unwrap();
		wire.set_read_timeout(Some(PATIENCE)).unwrap();
		let cookies = [peered_v38(&mut node, &wire), peered_v38(&mut peer, &wire)];
		wire.set_read_timeout(Some(Duration::from_millis(20)))
			.unwrap();
		let hash = block.header.id();
		// Another asks the peer for the block, and is given it.
		let ask = Message::GetParts {
			echo: cookies[1],
			id: hash,
			tag: 1,
			runs: vec![(0, 1)],
		};
		let mut request = Request::new(0, wire.local_addr().unwrap(), 0);
		peer.take(&mut request, &ask.encode());
		assert_eq!(request.sent[0].kind, Some("PART"));
		while wire.recv_from(&mut [0u8; 1500]).is_ok() {}
		voted(node.chain.as_ref().unwrap(), hash);
		node.tick(time::now());
		let went = passed(&wire, (&mut node, &mut peer), cookies);
		let log = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(
			!log.contains("Strike against"),
			"the peer was struck for giving the block that it has, and had given of late, by the \
			 id that a miner voted for as a file ({went:?})"
		);
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(&other);
	}

	#[test]
	fn server_file_voted_by_the_hash_of_an_announcement_strikes_no_relay_that_holds_it() {
		// A miner votes for a consensus file by the hash of a wallet's
		// announcement, which costs whoever made it nothing, and which the
		// relays that the wallet said it to hold by that hash. A node that
		// counts the vote asks a peer for the file of that hash: and the
		// peer, a relay, gives what it holds by it, as it gives it to
		// whoever would pay that wallet. The node cannot know of itself
		// that it is no file, having neither a block nor a transaction of
		// that id: and the relay, which did what every honest relay does,
		// is not to be struck for it. Else one vote has every node strike
		// the relays, each time it is their turn to be asked, and ban them.
		use crate::relay::{Heard, Relay};
		use crate::{mlkem, sealed, slhdsa};
		let name = "server_file_voted_by_the_hash_of_an_announcement";
		let (dir, mut node, _) = listening(name, true);
		let (other, mut peer, _) = listening(&format!("{}_relay", name), false);
		let now = time::now();
		let wallet = slhdsa::keygen(&[3; 32]);
		let sealing = mlkem::keygen(&[3; 64]);
		let kyber = sealing.public_key().try_into().unwrap();
		let bytes = sealed::announce(&wallet, kyber, (1, now / 1000 + 100), 0);
		let hash = sealed::announce_hash(&bytes);
		let at = SocketAddr::from(([10, 0, 0, 2], 1));
		let none = |_: &Name| None;
		let mut relay = Relay::new(10);
		let said = (sealed::id_of(wallet.public_key()), 1, hash);
		assert!(relay.said(at, said, now).1.is_some());
		assert_eq!(relay.announced(at, &hash, bytes, &none, now), Heard::Held);
		assert!(relay.object(&hash).is_some());
		chained(peer.chain.as_ref().unwrap()).relay = Some(relay);
		let wire = UdpSocket::bind("127.0.0.1:0").unwrap();
		wire.set_read_timeout(Some(PATIENCE)).unwrap();
		let cookies = [peered_v38(&mut node, &wire), peered_v38(&mut peer, &wire)];
		wire.set_read_timeout(Some(Duration::from_millis(20)))
			.unwrap();
		voted(node.chain.as_ref().unwrap(), hash);
		node.tick(time::now());
		let went = passed(&wire, (&mut node, &mut peer), cookies);
		let log = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(
			!log.contains("Strike against"),
			"the relay was struck for giving the announcement that it holds by the hash that a \
			 miner voted for as a file ({went:?})"
		);
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(&other);
	}

	/// Puts a file of onion mode in force on the node of `shared`, of
	/// three relays, none of them a peer of the test's: where the first
	/// of them is.
	fn onion_in_force(shared: &Shared) -> SocketAddr {
		onion_of(shared, 2)
	}

	/// The same, of the three relays whose addresses end in `first` and
	/// in the two numbers after it.
	fn onion_of(shared: &Shared, first: u8) -> SocketAddr {
		let relay = |host: u8| SocketAddr::from(([10, 0, 0, host], 3737));
		let listed = |host: u8| {
			format!(
				"relay {} {}\n",
				crate::address::encode(&[host; 32]),
				relay(host)
			)
		};
		let text: String = (first..first + 3).map(listed).collect();
		let text = format!("mode onion\n{}", text);
		let mut guard = chained(shared);
		guard.consensus.force(text.as_bytes());
		assert!(guard.by_ways());
		relay(first)
	}

	/// Has the node of `shared` say what its wallet online, `online`,
	/// says, `outs`, as the node says it ([`crate::routed::Routed::wallet`]):
	/// what of it is said to a node as it is, from the node's own
	/// address, and not along a way.
	fn said_direct(
		shared: &Shared,
		online: &mut crate::online::Online,
		outs: Vec<crate::online::Out>,
		now: u64,
	) -> Vec<crate::online::Out> {
		let mut guard = chained(shared);
		let relays = guard.onion_relays();
		let onion = |addr: &SocketAddr| relays.iter().find(|listed| listed.1 == *addr).copied();
		let listed = |addr: &SocketAddr| relays.iter().any(|listed| listed.1 == *addr);
		let values = |_: &Name| None;
		let mut random = crate::server::chance;
		let mut ctx = crate::routed::Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		let (direct, _, _) = guard
			.routed
			.wallet(online, outs, (&onion, &values), &mut ctx, now);
		direct
	}

	/// Two wallets online, of which the first pays the second through
	/// the node at `point`, as far as its slate, sealed, is offered
	/// there: both, and the offer.
	fn paying_at(
		point: SocketAddr,
		now: u64,
	) -> (
		crate::online::Online,
		crate::online::Online,
		crate::online::Out,
	) {
		use crate::online::{Online, Out};
		use crate::slate::Slate;
		use crate::slhdsa;
		let mut random = crate::server::chance;
		let mut payer = Online::new(slhdsa::keygen(&[3; 32]), now, &mut random).unwrap();
		let mut paid = Online::new(slhdsa::keygen(&[4; 32]), now, &mut random).unwrap();
		let to = paid.id();
		// What the wallet paid announces, as the node that it is reached
		// at gives it to whoever asks.
		let (said, _) = paid.tick(&[(point, to)], now, &mut random);
		let Some(Out::Session(_, _, _, hash, _)) = said.first() else {
			panic!("not said: {:?}", said);
		};
		let announced = paid.object(hash).unwrap();
		let slate = Slate::begun([1; 16], (5, 1), [2; 32], b"", b"");
		payer.pay((to, false), slate, vec![point], now).unwrap();
		let (asks, _) = payer.tick(&[], now, &mut random);
		assert_eq!(asks, [Out::GetAnnounce(point, to)]);
		let (fetches, _) = payer.announced_is(point, &to, hash, now);
		assert_eq!(fetches, [Out::Fetch(point, sync::Object::Announce, *hash)]);
		let values = |_: &Name| None;
		let (mut offers, _) =
			payer.announcement(point, (hash, &announced), &values, now, &mut random);
		let offer = offers.pop().expect("an offer");
		assert!(matches!(offer, Out::Offer(at, whom, _, _) if (at, whom) == (point, to)));
		(payer, paid, offer)
	}

	/// What the node gives the peer at `from` that asks it for the first
	/// part of what is known by `id`: the name of it.
	fn asked_of_v56(
		listener: &mut Listener,
		shared: &Shared,
		from: SocketAddr,
		id: &Digest,
	) -> Option<&'static str> {
		// (As a sealed message, and as an announcement: as a peer asks
		// that knows which it is, with GET_OBJECT.)
		let reachable = [(from, [5; 16])];
		let runs = [(0, 1)];
		[sync::Object::Sealed, sync::Object::Announce]
			.into_iter()
			.find_map(|kind| {
				let mut request = Request::new(0, from, 0);
				let asked = (id, 1, &runs[..]);
				listener.object_parts(shared, &reachable, from, kind, asked, &mut request);
				request.sent[0].kind
			})
	}

	/// What the node sends the peer at the socket `peer`, which says
	/// `message` to it, of what wallets say through a node: the names of
	/// the messages that come of it in a little while.
	fn answered_to(
		listener: &mut Listener,
		shared: &Shared,
		peer: &UdpSocket,
		message: Message,
	) -> Vec<&'static str> {
		let from = peer.local_addr().unwrap();
		let reachable = [(from, [5; 16])];
		let mut request = Request::new(0, from, 0);
		listener.wallets(shared, &reachable, from, message, &mut request);
		let little = Duration::from_millis(200);
		peer.set_read_timeout(Some(little)).unwrap();
		let mut names = Vec::new();
		let mut datagram = [0u8; 1500];
		while let Ok((len, _)) = peer.recv_from(&mut datagram) {
			let message = Message::decode(&datagram[..len]);
			names.push(message.map_or("no message", |message| message.name()));
		}
		names
	}

	#[test]
	fn server_sealed_slate_by_ways_not_given_to_a_peer_that_asks() {
		// Onion mode, and the other way about: a wallet pays, and its
		// slate, sealed, goes along a way to the relay that the wallet
		// paid is reached at. It is offered to no node, and none has need
		// to ask this node for it. But the wallet that is paid has its
		// id, and so has that relay: and a peer that asks this node for
		// parts of it, by that id, is to be given nothing. Else whoever
		// is paid asks every node there is, and the one that gives it,
		// and is no relay, is the node of the wallet that pays.
		use crate::online::Out;
		let (dir, mut listener, _) = listening(
			"server_sealed_slate_by_ways_not_given_to_a_peer_that_asks",
			false,
		);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let point = onion_in_force(&shared);
		let (mut payer, _, offer) = paying_at(point, now);
		let Out::Offer(_, _, id, _) = offer else {
			panic!("not offered: {:?}", offer);
		};
		let direct = said_direct(&shared, &mut payer, vec![offer], now);
		assert!(direct.is_empty(), "offered to a node: {:?}", direct);
		chained(&shared).online = Some(payer);
		// A peer that is none of the relays asks for it, by its id.
		let asker = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = asker.local_addr().unwrap();
		assert_eq!(
			asked_of_v56(&mut listener, &shared, from, &id),
			None,
			"the wallet's sealed slate, which goes by a way, was given to a peer that asked for it by its id: so the node that pays is found"
		);
		assert!(
			listener.served.get(&id).is_none(),
			"and it is kept, to be given to whoever asks later"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_announcement_by_ways_not_given_to_a_peer_that_asks() {
		// Onion mode. What a wallet announces along a way carries the
		// way's number, and is another thing than what it would say from
		// its own address: which, by ways, no node has need to ask this
		// node for. But that has a hash too, which the seeds gave to
		// whoever asked while the wallet was reached at them: in init
		// mode, before the file came into force, or while the node took
		// the network to be in it. A peer that asks this node for parts
		// of it, by that hash, is to be given nothing. Else whoever has
		// a wallet's address, and no more than that, asks every node
		// there is, and the one that gives it is the node of that wallet.
		use crate::online::{Online, Out};
		use crate::slhdsa;
		let (dir, mut listener, _) = listening(
			"server_announcement_by_ways_not_given_to_a_peer_that_asks",
			false,
		);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let point = onion_in_force(&shared);
		let mut random = crate::server::chance;
		let mut online = Online::new(slhdsa::keygen(&[3; 32]), now, &mut random).unwrap();
		let id = online.id();
		let (said, _) = online.tick(&[(point, id)], now, &mut random);
		let Some(Out::Session(_, _, _, hash, _)) = said.first().cloned() else {
			panic!("not said: {:?}", said);
		};
		// (That it is there is said to the relay along a way, and to no
		// node from the node's own address.)
		let direct = said_direct(&shared, &mut online, said, now);
		assert!(direct.is_empty(), "said to a node: {:?}", direct);
		chained(&shared).online = Some(online);
		let asker = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = asker.local_addr().unwrap();
		assert_eq!(
			asked_of_v56(&mut listener, &shared, from, &hash),
			None,
			"what the wallet announces was given to a peer that asked for it by its hash, though the wallet is reached by ways: so its node is found by its address"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_sealed_given_to_the_node_it_was_offered_to_and_no_other() {
		// Init mode: a wallet answers a slate that came by a seed, and
		// offers its answer to that seed, which asks for it and is given
		// it. Whoever the answer is sealed to has its id as well: and
		// asks this node for parts of it by that id, as a peer that was
		// offered nothing. It is to be given nothing, though the seed had
		// it a moment ago. Else whoever paid asks every node there is,
		// and the one that gives it, and is no seed, is the node of the
		// wallet that was paid: and it is no help that the wallet gives
		// it to the seed alone, where the node keeps what the seed was
		// given for whoever asks next.
		use crate::online::{Asked, Online, Out};
		use crate::slate::Slate;
		use crate::{mlkem, slhdsa};
		let (dir, mut listener, _) = listening(
			"server_sealed_given_to_the_node_it_was_offered_to_and_no_other",
			false,
		);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let seeded = UdpSocket::bind("127.0.0.1:0").unwrap();
		let seed = seeded.local_addr().unwrap();
		{
			let mut guard = chained(&shared);
			guard.seeds = vec![Some(seed)];
			assert!(!guard.by_ways());
		}
		let mut random = crate::server::chance;
		let mut online = Online::new(slhdsa::keygen(&[3; 32]), now, &mut random).unwrap();
		let slate = Slate::begun([1; 16], (5, 1), [2; 32], b"", b"");
		let asked = Asked {
			slate: slate.clone(),
			reply: mlkem::keygen(&[7; 64]).public_key().to_vec(),
			id: [9; 32],
			by: seed,
		};
		let offer = online.answer(&asked, &slate, now, &mut random).unwrap();
		let Out::Offer(to, _, id, _) = offer else {
			panic!("not offered: {:?}", offer);
		};
		assert_eq!(to, seed);
		// (Offered to the seed as it is, there being no ways.)
		let direct = said_direct(&shared, &mut online, vec![offer.clone()], now);
		assert_eq!(direct, [offer]);
		chained(&shared).online = Some(online);
		// The seed asks for it, and is given it.
		assert_eq!(
			asked_of_v56(&mut listener, &shared, seed, &id),
			Some("PART")
		);
		// And then a peer that is not the seed, by its id.
		let asker = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = asker.local_addr().unwrap();
		assert_eq!(
			asked_of_v56(&mut listener, &shared, from, &id),
			None,
			"the wallet's sealed answer was given to a peer that it was not offered to, which asked for it by its id after the seed had it: so its node is found"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_offer_of_a_peer_for_the_wallet_not_asked_for() {
		// Onion mode: what is for the wallet comes down its way, and
		// nothing for it is offered to its node by a peer. A peer that is
		// no relay offers this node a message for the wallet's id, which
		// is its address, and all that the peer need have of it: and the
		// node is to ask it for nothing, as no other node would. Else
		// whoever has an address offers as much to every node there is,
		// and the one that asks for it is the node of that wallet.
		use crate::online::Online;
		use crate::slhdsa;
		let (dir, mut listener, _) =
			listening("server_offer_of_a_peer_for_the_wallet_not_asked_for", false);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let point = onion_in_force(&shared);
		let mut random = crate::server::chance;
		let mut online = Online::new(slhdsa::keygen(&[3; 32]), now, &mut random).unwrap();
		let id = online.id();
		let (said, _) = online.tick(&[(point, id)], now, &mut random);
		let direct = said_direct(&shared, &mut online, said, now);
		assert!(direct.is_empty(), "said to a node: {:?}", direct);
		chained(&shared).online = Some(online);
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		let offer = Message::Offer {
			echo: [5; 16],
			to: id,
			id: [8; 32],
			length: 1000,
		};
		let sent = answered_to(&mut listener, &shared, &peer, offer);
		assert!(
			sent.is_empty(),
			"a peer that is no relay offered a message for the wallet, which is reached by ways, and its node sent that peer {:?}: so the node is found by the wallet's address",
			sent
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_offer_of_what_the_wallet_took_not_answered_to_a_peer() {
		// Onion mode: a wallet took a slate that came down its way.
		// Whoever sealed it has its id, and offers a thing of that id to
		// this node, as a peer that is no relay. The node is to say
		// nothing to it. Not that the message was taken: which only the
		// node of the wallet that took it says, for as long as it keeps
		// the id, two hours and more. Else whoever pays a wallet offers
		// as much to every node there is, and the one that says so is
		// the node of the wallet that was paid.
		use crate::online::{Event, Out};
		use crate::relay::Notice;
		let (dir, mut listener, _) = listening(
			"server_offer_of_what_the_wallet_took_not_answered_to_a_peer",
			false,
		);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let point = onion_in_force(&shared);
		let (payer, mut paid, offer) = paying_at(point, now);
		let Out::Offer(_, to, id, length) = offer else {
			panic!("not offered: {:?}", offer);
		};
		let sealed = payer.object(&id).unwrap();
		let (told, events) = paid.sealed(point, &id, &sealed, now);
		assert_eq!(told, [Out::Notice(point, id, Notice::Taken)]);
		assert!(matches!(events[..], [Event::Asked(_)]), "not taken");
		chained(&shared).online = Some(paid);
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		let again = Message::Offer {
			echo: [5; 16],
			to,
			id,
			length,
		};
		let sent = answered_to(&mut listener, &shared, &peer, again);
		assert!(
			sent.is_empty(),
			"a peer that is no relay offered the id of a message that the wallet took down its way, and its node sent that peer {:?}: so the node that was paid is found",
			sent
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_offer_in_answer_to_the_wallet_not_asked_for_of_a_peer() {
		// Onion mode: a wallet pays, and its slate went along a way: the
		// answer comes back by that way, and by no other. Whoever is paid
		// has the id of the slate, and offers this node, as a peer that
		// is no relay, a thing in answer to it. The node is to ask it for
		// nothing: only the node of the wallet that pays would, for as
		// long as it waits for the answer, which is for whoever is paid
		// to give or to keep back. Else whoever is paid offers as much to
		// every node there is, and the one that asks for it is the node
		// of the wallet that pays.
		use crate::online::Out;
		let (dir, mut listener, _) = listening(
			"server_offer_in_answer_to_the_wallet_not_asked_for_of_a_peer",
			false,
		);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let point = onion_in_force(&shared);
		let (mut payer, _, offer) = paying_at(point, now);
		let Out::Offer(_, _, id, _) = offer else {
			panic!("not offered: {:?}", offer);
		};
		let direct = said_direct(&shared, &mut payer, vec![offer], now);
		assert!(direct.is_empty(), "offered to a node: {:?}", direct);
		chained(&shared).online = Some(payer);
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		let answer = Message::Offer {
			echo: [5; 16],
			to: id,
			id: [8; 32],
			length: 1000,
		};
		let sent = answered_to(&mut listener, &shared, &peer, answer);
		assert!(
			sent.is_empty(),
			"a peer that is no relay offered an answer to the slate that the wallet gave along a way, and its node sent that peer {:?}: so the node that pays is found",
			sent
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_wallet_of_init_mode_found_by_no_peer_that_it_is_not_reached_at() {
		// Init mode: a wallet is reached at a seed, which asks its node
		// for what it announces, and offers it what is for it. No other
		// node has need to: whoever pays asks the seed. A peer that is
		// no seed has the wallet's address, and has of the seed, which
		// gives it to whoever asks, the hash of what the wallet
		// announces. It asks this node for parts of that, and offers it a
		// message for the wallet: and is to be given nothing, and asked
		// for nothing. Else whoever has an address finds the node of its
		// wallet, which the seeds alone were to see.
		use crate::online::{Online, Out};
		use crate::slhdsa;
		let (dir, mut listener, _) = listening(
			"server_wallet_of_init_mode_found_by_no_peer_that_it_is_not_reached_at",
			false,
		);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let seeded = UdpSocket::bind("127.0.0.1:0").unwrap();
		let seed = seeded.local_addr().unwrap();
		{
			let mut guard = chained(&shared);
			guard.seeds = vec![Some(seed)];
			assert!(!guard.by_ways());
		}
		let mut random = crate::server::chance;
		let mut online = Online::new(slhdsa::keygen(&[3; 32]), now, &mut random).unwrap();
		let id = online.id();
		let (said, _) = online.tick(&[(seed, id)], now, &mut random);
		let Some(Out::Session(_, _, _, hash, _)) = said.first().cloned() else {
			panic!("not said: {:?}", said);
		};
		// (Said to the seed as it is, there being no ways.)
		let direct = said_direct(&shared, &mut online, said.clone(), now);
		assert_eq!(direct, said);
		chained(&shared).online = Some(online);
		// A peer that is not the seed asks for what the wallet announces,
		// by its hash: and then the seed, which is given it.
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = peer.local_addr().unwrap();
		assert_eq!(
			asked_of_v56(&mut listener, &shared, from, &hash),
			None,
			"what the wallet announces was given to a peer that the wallet is not reached at, which asked for it by its hash: so its node is found by its address"
		);
		assert_eq!(
			asked_of_v56(&mut listener, &shared, seed, &hash),
			Some("PART")
		);
		// And the peer offers a message for the wallet.
		let offer = Message::Offer {
			echo: [5; 16],
			to: id,
			id: [8; 32],
			length: 1000,
		};
		let sent = answered_to(&mut listener, &shared, &peer, offer);
		assert!(
			sent.is_empty(),
			"a peer that the wallet is not reached at offered a message for it, and its node sent that peer {:?}: so the node is found by the wallet's address",
			sent
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_state_from_the_address_of_a_relay_not_taken_for_what_its_way_says() {
		// Onion mode: a wallet is reached at a relay by a way, and the
		// relay says along that way what it holds of the wallet. It knows
		// the wallet by its id, and not where its node is. So it says to
		// a node, from its own address and by no way, that it holds
		// nothing of that wallet: which is to be nothing to that node, as
		// it is to every node whose wallet that is not. Else the wallet's
		// node, and no other, says along its way a second later that it
		// is there, with its announcement, which was not due for half a
		// minute: and the relay, which says as much to half the nodes
		// there are, and then to half of those, has the node of any
		// wallet that is reached at it in a few seconds.
		use crate::online::{Online, SAY_AGAIN};
		use crate::slhdsa;
		let (dir, mut listener, _) = listening(
			"server_state_from_the_address_of_a_relay_not_taken_for_what_its_way_says",
			false,
		);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let point = onion_in_force(&shared);
		let mut random = crate::server::chance;
		let mut online = Online::new(slhdsa::keygen(&[3; 32]), now, &mut random).unwrap();
		let (id, seq) = (online.id(), online.seq());
		let nodes = [(point, id)];
		let (said, _) = online.tick(&nodes, now, &mut random);
		assert_eq!(said.len(), 1);
		let direct = said_direct(&shared, &mut online, said, now);
		assert!(direct.is_empty(), "said to a node: {:?}", direct);
		// (The relay holds the wallet's last, as it said along the way.)
		assert_eq!(online.state(point, &id, seq, false), None);
		chained(&shared).online = Some(online);
		// The relay says to this node, as a peer, that it holds nothing.
		let nothing = Message::SessionState {
			echo: [5; 16],
			id,
			seq: 0,
		};
		let mut request = Request::new(0, point, 0);
		listener.wallets(&shared, &[], point, nothing, &mut request);
		let mut guard = chained(&shared);
		let online = guard.online.as_mut().unwrap();
		let (said, _) = online.tick(&nodes, now + SAY_AGAIN, &mut random);
		assert!(
			said.is_empty(),
			"a relay said from its own address that it holds nothing of the wallet, and the wallet's node took it for what the relay says along the wallet's way, and says there at once {:?}: so the relay finds the node",
			said
		);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_notice_from_the_address_of_a_relay_not_taken_for_what_its_way_says() {
		// Onion mode: a wallet pays, and gave its slate along a way to
		// the relay that the wallet paid is reached at: which is to say
		// along that way what became of it, and until it does the slate
		// is given again every two seconds. The relay knows whom the
		// slate is for, and its id, and not where the node is that pays.
		// So it says nothing along the way, and says to a node, from its
		// own address, that the slate was passed on: which is to be
		// nothing to that node. Else the node of the wallet that pays,
		// and no other, gives the slate no more: and the relay, which
		// watches the way, learns of the nodes that it said so to whether
		// one of them pays that wallet.
		use crate::online::{Out, RESEND};
		use crate::relay::Notice;
		let (dir, mut listener, _) = listening(
			"server_notice_from_the_address_of_a_relay_not_taken_for_what_its_way_says",
			false,
		);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let point = onion_in_force(&shared);
		let (mut payer, _, offer) = paying_at(point, now);
		let Out::Offer(_, _, id, _) = offer else {
			panic!("not offered: {:?}", offer);
		};
		let direct = said_direct(&shared, &mut payer, vec![offer.clone()], now);
		assert!(direct.is_empty(), "offered to a node: {:?}", direct);
		chained(&shared).online = Some(payer);
		// The relay says to this node, as a peer, that it was passed on.
		let passed = Message::Notice {
			echo: [5; 16],
			id,
			what: Notice::Passed.code(),
		};
		let mut request = Request::new(0, point, 0);
		listener.wallets(&shared, &[], point, passed, &mut request);
		let mut random = crate::server::chance;
		let mut guard = chained(&shared);
		let online = guard.online.as_mut().unwrap();
		let (said, _) = online.tick(&[], now + RESEND, &mut random);
		assert!(
			said.contains(&offer),
			"a relay said from its own address that the wallet's slate was passed on, and the node that pays took it for what the relay says along the way, and gives the slate no more (it says {:?}): so the relay finds the node that pays",
			said
		);
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_answer_by_a_way_not_offered_from_the_node_when_its_relay_is_listed_no_longer() {
		// Onion mode: a wallet answers a slate that came down its way,
		// and its answer goes back along a way to the relay that the
		// slate came by, and again every two seconds until that relay
		// says what became of it: which it does not say. Then another
		// file is in force, which does not list that relay. The answer is
		// to be offered to it no more, there being no way to it: and not
		// from the node's own address, as to a seed of init mode. Else a
		// relay that knows it is to be listed no longer keeps back what
		// it is to say, and has of each wallet that answered by it of
		// late an offer from that wallet's node, of an answer that it
		// knows the wallet by.
		use crate::online::{Asked, Online, Out, RESEND};
		use crate::slate::Slate;
		use crate::{mlkem, slhdsa};
		let (dir, listener, _) = listening(
			"server_answer_by_a_way_not_offered_from_the_node_when_its_relay_is_listed_no_longer",
			false,
		);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let point = onion_in_force(&shared);
		let mut random = crate::server::chance;
		let mut online = Online::new(slhdsa::keygen(&[3; 32]), now, &mut random).unwrap();
		let id = online.id();
		let slate = Slate::begun([1; 16], (5, 1), [2; 32], b"", b"");
		let asked = Asked {
			slate: slate.clone(),
			reply: mlkem::keygen(&[7; 64]).public_key().to_vec(),
			id: [9; 32],
			by: point,
		};
		let offer = online.answer(&asked, &slate, now, &mut random).unwrap();
		assert!(matches!(offer, Out::Offer(to, ..) if to == point));
		chained(&shared).online = Some(online);
		// What the node sends that relay, which is a peer of it, as it
		// says what its wallet says, `outs` ([`super::said`]): the names
		// of the messages.
		let relayed = [(point, [7u8; 16])];
		let says = |outs: Vec<Out>, at: u64| {
			let mut guard = chained(&shared);
			let relays = guard.onion_relays();
			let Chained {
				sync,
				relay,
				online,
				routed,
				handshakes,
				aside,
				..
			} = &mut *guard;
			let values = |_: &Name| None;
			let through = super::Through {
				sync,
				relay,
				online,
				routed,
				handshakes,
				aside,
				relays: &relays,
				values: &values,
			};
			let (messages, _) = super::said(through, &relayed, (outs, Vec::new()), Vec::new(), at);
			let of = |(to, message): &(SocketAddr, Message)| (*to == point).then(|| message.name());
			messages.iter().filter_map(of).collect::<Vec<_>>()
		};
		let sent = says(vec![offer], now);
		assert!(sent.is_empty(), "sent to the relay as a peer: {:?}", sent);
		// Another file, of other relays, at one of which the wallet is
		// reached now: and the answer is due again.
		let other = onion_of(&shared, 3);
		assert_ne!(other, point);
		let nodes = [(other, id)];
		let later = now + RESEND;
		let (again, _) = chained(&shared)
			.online
			.as_mut()
			.unwrap()
			.tick(&nodes, later, &mut random);
		let sent = says(again, later);
		assert!(
			sent.is_empty(),
			"the wallet's answer, which went by a way, is offered from the node's own address to the relay that it went to, that relay being listed no longer: it is sent {:?}",
			sent
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_tick_unbound() {
		// A relay holds a session of a name under a name while the name
		// stands for the key that signed its certificate: and lets go of
		// it in the tick that finds it no longer does. Here the name is
		// registered to nobody, the chain having no names.
		use crate::relay::{Heard, Relay};
		use crate::{mlkem, sealed, slhdsa, subname};
		let (dir, mut listener, _) = listening("server_tick_unbound", false);
		let shared = listener.chain.clone().unwrap();
		let now = time::now();
		let (carol, bob) = (slhdsa::keygen(&[3; 32]), slhdsa::keygen(&[2; 32]));
		let (carol_id, bob_id) = (
			sealed::id_of(carol.public_key()),
			sealed::id_of(bob.public_key()),
		);
		let (label, shop) = (Name::new("pay").unwrap(), Name::new("shop").unwrap());
		let point = subname::point(&label, &shop);
		let values = |name: &Name| (*name == shop).then_some(carol_id);
		let expires = now / 1000 + 100;
		let cert = subname::certify(&carol, (&label, &shop), &bob_id, (1, expires));
		let sealing = mlkem::keygen(&[2; 64]);
		let kyber = sealing.public_key().try_into().unwrap();
		let bytes = [sealed::announce(&bob, kyber, (1, expires), 0), cert].concat();
		let hash = sealed::announce_hash(&bytes);
		let at = SocketAddr::from(([10, 0, 0, 2], 1));
		let mut relay = Relay::new(10);
		assert!(relay.said(at, (point, 1, hash), now).1.is_some());
		assert_eq!(relay.announced(at, &hash, bytes, &values, now), Heard::Held);
		// (In time, it is held still: it is not old, nor run out.)
		relay.tick(now + 1000);
		assert!(relay.session(&point).is_some());
		chained(&shared).relay = Some(relay);
		listener.tick(now + 1000);
		let guard = chained(&shared);
		let relay = guard.relay.as_ref().unwrap();
		assert!(relay.session(&point).is_none(), "held after the tick");
		drop(guard);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_views_not_made() {
		// A state as it was after a block that there is none of, for the
		// host that asked, is not counted against it: it may ask of
		// another block at once, and have that made. Nor against all.
		let dir = fresh("server_views_not_made");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let tried = std::cell::Cell::new(0);
		let at = |host: u8| SocketAddr::from(([10, 0, 0, host], 1));
		for block in 0..2 * sync::VIEWS as u8 {
			let made = updates.past(&[block; 32], &at(1), false, |_| {
				tried.set(tried.get() + 1);
				None
			});
			assert!(made.is_none());
			assert_eq!(tried.get(), usize::from(block) + 1, "block {}", block);
		}
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_view_in_use_not_put_out_by_other_hosts() {
		// A node that begins from a proof has a view made of the state
		// after a block, and asks for piece after piece of it. When the
		// while is out, four other hosts have each one made of another
		// block, and between each the node asks again of its own: its
		// view, being used the whole time, should be kept, and not put
		// out by the hosts that only had theirs made.
		let dir = fresh("server_view_in_use_not_put_out_by_other_hosts");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let at = |host: u8| SocketAddr::from(([10, host, 0, 1], 1));
		let make = |s: &Arc<super::Snapshot<FileBackend>>| s.past(0).ok().flatten();
		let ours = [100; 32];
		assert!(updates.past(&ours, &at(100), false, make).is_some());
		// The while is out: as though what was made was made long ago.
		{
			let mut waiting = updates.0.waiting();
			let long_ago = Instant::now()
				.checked_sub(super::VIEWS_EVERY + Duration::from_secs(1))
				.unwrap();
			waiting.made = Some((long_ago, sync::VIEWS));
			for since in waiting.made_for.values_mut() {
				*since = long_ago;
			}
		}
		for host in 1..=sync::VIEWS as u8 {
			let theirs = updates.past(&[host; 32], &at(host), false, make);
			assert!(theirs.is_some(), "host {}", host);
			// The node asks for a piece of its own between each: it is
			// given what is kept, and nothing is made for it.
			let made = std::cell::Cell::new(false);
			let again = updates.past(&ours, &at(100), false, |s| {
				made.set(true);
				make(s)
			});
			assert!(
				again.is_some() && !made.get(),
				"the view in use was put out after host {} had one made",
				host
			);
		}
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	/// Makes the while of the views made of late be out, for `updates`:
	/// as though all that was made was made long ago.
	fn views_while_out(updates: &super::Updates) {
		let mut waiting = updates.0.waiting();
		let long_ago = Instant::now()
			.checked_sub(super::VIEWS_EVERY + Duration::from_secs(1))
			.unwrap();
		waiting.made = Some((long_ago, sync::VIEWS));
		for since in waiting.made_for.values_mut() {
			*since = long_ago;
		}
	}

	#[test]
	fn server_view_in_use_not_put_out_by_hosts_all_at_once() {
		// A node that begins from a proof has a view made, and reads it.
		// When the while is out, four hosts of four networks have each a
		// view made, one straight after another, before the node asks
		// again: as they would, sending all at the while's start. The
		// view that the node reads should be kept still: had it been
		// used last of all before they came, it was in use no less.
		let dir = fresh("server_view_in_use_not_put_out_by_hosts_all_at_once");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let at = |host: u8| SocketAddr::from(([10, host, 0, 1], 1));
		let make = |s: &Arc<super::Snapshot<FileBackend>>| s.past(0).ok().flatten();
		let ours = [100; 32];
		assert!(updates.past(&ours, &at(100), false, make).is_some());
		// It reads it once more, before the while is out.
		assert!(updates.past(&ours, &at(100), false, |_| None).is_some());
		views_while_out(&updates);
		for host in 1..=sync::VIEWS as u8 {
			assert!(
				updates.past(&[host; 32], &at(host), false, make).is_some(),
				"host {}",
				host
			);
		}
		let made = std::cell::Cell::new(false);
		let again = updates.past(&ours, &at(100), false, |s| {
			made.set(true);
			make(s)
		});
		assert!(
			again.is_some() && !made.get(),
			"the view in use was put out by {} hosts that came all at once",
			sync::VIEWS
		);
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_view_being_made_not_put_out_by_other_hosts() {
		// A view is long to make. While the node's is being made, the
		// while runs out, and four other hosts have each one made: what
		// was made for the node, all that work, should be kept for it,
		// and not let go for being put out before it was done.
		let dir = fresh("server_view_being_made_not_put_out_by_other_hosts");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let at = |host: u8| SocketAddr::from(([10, host, 0, 1], 1));
		let make = |s: &Arc<super::Snapshot<FileBackend>>| s.past(0).ok().flatten();
		let ours = [100; 32];
		let first = updates.past(&ours, &at(100), false, |s| {
			// Meanwhile, with nothing held.
			views_while_out(&updates);
			for host in 1..=sync::VIEWS as u8 {
				assert!(
					updates.past(&[host; 32], &at(host), false, make).is_some(),
					"host {}",
					host
				);
			}
			make(s)
		});
		assert!(first.is_some());
		let made = std::cell::Cell::new(false);
		let again = updates.past(&ours, &at(100), false, |s| {
			made.set(true);
			make(s)
		});
		assert!(
			again.is_some() && !made.get(),
			"the view was let go, being put out while it was made"
		);
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_views_not_all_made_for_one_network() {
		// Four hosts of one network have each a view made, as many as
		// are made in a while: a node of another network, that begins
		// from a proof, asks then of its own block, and has nothing. One
		// network, of a few addresses, should not have every view that
		// is made in a while made for it.
		let dir = fresh("server_views_not_all_made_for_one_network");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let make = |s: &Arc<super::Snapshot<FileBackend>>| s.past(0).ok().flatten();
		// (Whether the network's later hosts have theirs made or not is
		// none of this test's.)
		for host in 1..=sync::VIEWS as u8 {
			let _ = updates.past(
				&[host; 32],
				&SocketAddr::from(([10, 1, 0, host], 1)),
				false,
				make,
			);
		}
		let ours = SocketAddr::from(([10, 2, 0, 1], 1));
		assert!(
			updates.past(&[100; 32], &ours, false, make).is_some(),
			"one network had every view of the while made for it"
		);
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_view_not_refused_to_a_network_for_one_host_of_it() {
		// One host keeps a view of its own in use, asking of it again and
		// again, and has it made again first each time the state is
		// written. A node of the same network, that begins from a proof,
		// asks of the block that such nodes ask of: it is to have that
		// made, and not be turned away for the other's sake.
		let dir = fresh("server_view_not_refused_to_a_network_for_one_host_of_it");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let make = |s: &Arc<super::Snapshot<FileBackend>>| s.past(0).ok().flatten();
		let theirs = SocketAddr::from(([10, 1, 0, 1], 1));
		assert!(updates.past(&[1; 32], &theirs, false, make).is_some());
		assert!(updates.past(&[1; 32], &theirs, false, |_| None).is_some());
		let ours = SocketAddr::from(([10, 1, 0, 2], 1));
		assert!(
			updates.past(&[100; 32], &ours, true, make).is_some(),
			"a node was refused the view that a node begins from, as another host of its \
			 network had one of its own"
		);
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_common_view_made_and_kept_though_all_are_in_use() {
		// Four hosts of four networks have each a view of their own made,
		// as many as are made in a while and kept, and keep them in use.
		// A node that begins from a proof asks of the block that such
		// nodes ask of: it is made for it all the same, and kept, so that
		// it is not made again for each piece it asks for.
		let dir = fresh("server_common_view_made_and_kept_though_all_are_in_use");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let make = |s: &Arc<super::Snapshot<FileBackend>>| s.past(0).ok().flatten();
		let at = |host: u8| SocketAddr::from(([10, host, 0, 1], 1));
		for host in 1..=sync::VIEWS as u8 {
			assert!(updates.past(&[host; 32], &at(host), false, make).is_some());
		}
		let ours = at(100);
		assert!(updates.past(&[100; 32], &ours, true, make).is_some());
		let made = std::cell::Cell::new(false);
		let again = updates.past(&[100; 32], &ours, true, |s| {
			made.set(true);
			make(s)
		});
		assert!(
			again.is_some() && !made.get(),
			"the common view was not kept"
		);
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_common_views_leave_room_for_networks() {
		// Just after the state is written, four hosts of anywhere ask
		// of the four common blocks, and read them again and again. Four
		// nodes of four networks, that begin from proofs of their own,
		// ask then of theirs: each is to have its own made, and kept. The
		// common ones are no network's, and should use up neither the
		// room of the networks' views nor how many of them are made.
		let dir = fresh("server_common_views_leave_room_for_networks");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let make = |s: &Arc<super::Snapshot<FileBackend>>| s.past(0).ok().flatten();
		let anywhere = |host: u8| SocketAddr::from(([20, host, 0, 1], 1));
		for host in 1..=super::COMMON_VIEWS as u8 {
			assert!(
				updates
					.past(&[host; 32], &anywhere(host), true, make)
					.is_some()
			);
		}
		let at = |host: u8| SocketAddr::from(([10, host, 0, 1], 1));
		for host in 1..=sync::VIEWS as u8 {
			let block = [100 + host; 32];
			assert!(
				updates.past(&block, &at(host), false, make).is_some(),
				"host {} was refused its view: the common ones took what may be made",
				host
			);
			// The common ones are read again between each.
			for common in 1..=super::COMMON_VIEWS as u8 {
				let read = updates.past(&[common; 32], &anywhere(common), true, |_| None);
				assert!(read.is_some(), "common view {} was put out", common);
			}
		}
		for host in 1..=sync::VIEWS as u8 {
			let made = std::cell::Cell::new(false);
			let again = updates.past(&[100 + host; 32], &at(host), false, |s| {
				made.set(true);
				make(s)
			});
			assert!(
				again.is_some() && !made.get(),
				"the view of host {} was put out for a common one",
				host
			);
		}
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_common_views_put_out_no_view_in_use() {
		// Four nodes of four networks have each a view of their own
		// made, and read it. Then four hosts ask of the four common
		// blocks: those are made, but none of the views in use is put
		// out for them.
		let dir = fresh("server_common_views_put_out_no_view_in_use");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let make = |s: &Arc<super::Snapshot<FileBackend>>| s.past(0).ok().flatten();
		let at = |host: u8| SocketAddr::from(([10, host, 0, 1], 1));
		for host in 1..=sync::VIEWS as u8 {
			assert!(
				updates
					.past(&[100 + host; 32], &at(host), false, make)
					.is_some()
			);
		}
		let anywhere = |host: u8| SocketAddr::from(([20, host, 0, 1], 1));
		for host in 1..=super::COMMON_VIEWS as u8 {
			assert!(
				updates
					.past(&[host; 32], &anywhere(host), true, make)
					.is_some()
			);
		}
		for host in 1..=sync::VIEWS as u8 {
			let made = std::cell::Cell::new(false);
			let again = updates.past(&[100 + host; 32], &at(host), false, |s| {
				made.set(true);
				make(s)
			});
			assert!(
				again.is_some() && !made.get(),
				"the view of host {}, in use, was put out for a common one",
				host
			);
		}
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_common_view_not_made_to_be_let_go() {
		// Where as many common views are kept as there are common blocks,
		// and all are in use, one of yet another block (the chain having
		// gone on) is not made only to be let go of, and made again for
		// each that asks: it is made once, and kept, or not made until
		// there is room.
		let dir = fresh("server_common_view_not_made_to_be_let_go");
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(100);
		let kept = state_in(&dir, [0; 32]);
		queue.wrote(
			(crate::chain::Stored::of(&store), kept.snapshot(), 0),
			kept.coming(),
		);
		let make = |s: &Arc<super::Snapshot<FileBackend>>| s.past(0).ok().flatten();
		let anywhere = |host: u8| SocketAddr::from(([20, host, 0, 1], 1));
		for host in 1..=super::COMMON_VIEWS as u8 {
			assert!(
				updates
					.past(&[host; 32], &anywhere(host), true, make)
					.is_some()
			);
		}
		let more = [50; 32];
		let first = updates.past(&more, &anywhere(50), true, make);
		let made = std::cell::Cell::new(false);
		let _ = updates.past(&more, &anywhere(51), true, |s| {
			made.set(true);
			make(s)
		});
		assert!(
			!(first.is_some() && made.get()),
			"a common view was made, let go of, and made again"
		);
		drop(store);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_common_views_about_the_sync_point() {
		// The views that are made for any that asks are of the blocks
		// about the sync point under the last: and of no others.
		let point = crate::config::DEFAULT_SYNC_POINT as u32;
		let tip = 1000;
		let common: Vec<u32> = (0..=tip)
			.filter(|height| super::common_view(*height, tip))
			.collect();
		let at = tip - point;
		assert_eq!(
			common,
			(at + 2 - super::COMMON_VIEWS..=at + 1).collect::<Vec<_>>()
		);
		assert!(super::common_view(0, 10), "below the sync point, the first");
	}

	#[test]
	fn server_loose_unwanted() {
		// A transaction that comes of a peer, which the pool would not
		// take whether it held or not, is not held to the rules: so a
		// peer does not have its signatures checked for nothing. Here it
		// pays out more than it takes in, as no transaction of anyone's
		// does, and would be a strike against the peer if it were looked
		// at: it takes in nothing, which the pool asks of every one.
		let (dir, mut listener, _) = listening("server_loose_unwanted", true);
		let shared = listener.chain.clone().unwrap();
		let transaction = Transaction {
			outputs: vec![Output {
				key: [1; 32],
				amount: 1,
				memo: [0; MEMO],
			}],
			..Transaction::default()
		};
		let id = transaction.id();
		{
			let mut guard = chained(&shared);
			let tip = guard.chain.tip();
			let holds = crate::pool::holds(&transaction, (tip.outputs(), tip.names()), 2);
			assert!(holds.is_err_and(|refused| super::condemns_transaction(&refused)));
			let seconds = time::now() / 1000;
			assert_eq!(
				guard.pool.would_take(&transaction, seconds),
				Err(Unwanted::NoInput)
			);
		}
		// A peer, which tells of it, is asked for it, and sends it.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.set_read_timeout(Some(PATIENCE)).unwrap();
		let from = sender.local_addr().unwrap();
		let Message::Hello { cookie, .. } = listener.peers.hello(&from, time::now()) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [9; 32],
			echo: cookie,
			cookie: [5; 16],
		};
		listener.take(&mut Request::new(0, from, 0), &ack.encode());
		assert_eq!(listener.peers.len(), 1);
		let received = || {
			let mut datagram = [0u8; 1500];
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			Message::decode(&datagram[..len]).unwrap()
		};
		let mut ours = None;
		for _ in 0..2 {
			if let Message::GetPeers { cookie, .. } = received() {
				ours = Some(cookie);
			}
		}
		let ours = ours.expect("a GET_PEERS");
		let have = Message::Have {
			echo: ours,
			ids: vec![id],
		};
		listener.take(&mut Request::new(0, from, 0), &have.encode());
		let tag = loop {
			if let Message::GetParts { tag, id: of, .. } = received()
				&& of == id
			{
				break tag;
			}
		};
		let bytes = body::encode(std::slice::from_ref(&transaction));
		let part = Message::Part {
			echo: ours,
			tag,
			check: sync::check_of(&bytes),
			length: bytes.len() as u32,
			index: 0,
			bytes,
		};
		let mut request = Request::new(0, from, 0);
		listener.take(&mut request, &part.encode());
		assert!(request.whole.is_some(), "it did not come whole");
		// Not looked at: no strike, and not in the pool.
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(!s.contains("Strike against"), "{}", s);
		assert!(chained(&shared).pool.get(&id).is_none());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_slates_per_minute() {
		// How many slates are answered in a minute is the node's to be
		// told: and what it is told is what it answers by.
		let dir = fresh("server_slates_per_minute");
		let (server, _running, _) = node_with(&dir, &[], |config| {
			config.max_slates_per_minute = 7;
		});
		assert_ne!(super::ASKED_A_MINUTE, 7);
		assert_eq!(chained(&server.chain().unwrap()).asked_most, 7);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_named() {
		// A name through a node: a transaction that commits to it is
		// taken and mined, and then one that reveals it. The node
		// tells of each, keeps the names in its store, and has none
		// of them in mind once they are kept.
		let dir = fresh("server_chain_named");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let mut config = local();
		config.no_mine = false;
		config.mine_to = Some(key.hash());
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let shared = server.chain().unwrap();
		assert!(wait_long(|| height(&server) >= 2));
		chained(&shared).mining = false;
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: key.hash(),
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let salt = [8; 32];
		// A transaction that spends what the block of the height
		// `spent` paid the miner, makes nothing, and has `operation`.
		let naming = |spent: u32, operation: Op| {
			let given = chain::subsidy(spent);
			let position = u64::from(spent) - 1;
			let spent = [(commitment(&key.hash(), given), position)];
			let operations = vec![operation];
			let id = Transaction::id_with(&spent, &[], &operations);
			Transaction {
				inputs: vec![Input {
					key,
					amount: given,
					position,
					signature: secret.sign(position as u32, &id),
				}],
				outputs: Vec::new(),
				operations,
				..Transaction::default()
			}
		};
		let mined = |transaction: &Transaction| {
			assert_eq!(give(&server, transaction), Ok(transaction.id()));
			assert_eq!(chained(&shared).pool.len(), 1);
			let before = height(&server);
			mine_to(&shared, before + 1);
			assert!(wait_long(|| chained(&shared).pool.is_empty()));
			before + 1
		};
		// The commit: an output of no amount, where the node says.
		let commit = Op::Commit {
			commit: alice.commit(&salt),
			memo: [6; MEMO],
		};
		mined(&naming(1, commit));
		let log = || fs::read_to_string(dir.join("main.log")).unwrap();
		// It tells of it after its chain is there: so the lines are
		// waited for.
		let line = "] Name committed to, at position ";
		let both = || log().contains(line) && log().contains(" transactions, pays ");
		assert!(wait_long(both), "{}", log());
		let told = log();
		let at = told.find(line).unwrap_or_else(|| panic!("{}", told)) + line.len();
		let position: u64 = told[at..].split(':').next().unwrap().parse().unwrap();
		let made = chained(&shared).chain.outputs().record(position).unwrap();
		assert_eq!((made.commitment, made.amount), (alice.commit(&salt), 0));
		// The miner's own output is after it: as the miner tells.
		let line = told
			.lines()
			.find(|line| line.contains(" transactions, pays "));
		let after = format!(" at position {}", position + 1);
		assert!(line.is_some_and(|line| line.ends_with(&after)), "{}", told);
		let paid = chained(&shared)
			.chain
			.outputs()
			.record(position + 1)
			.unwrap();
		assert_eq!(paid.commitment, commitment(&key.hash(), paid.amount));
		assert!(
			told.contains("taken: spends 1, makes 0, 1 on names, leaves "),
			"{}",
			told
		);
		assert!(chained(&shared).chain.names().record(&alice.name).is_none());
		// The reveal: the name is registered, and the commitment's
		// output is there no more.
		let reveal = Op::Reveal {
			record: alice,
			salt,
			position,
		};
		// (As many blocks on as a name may be revealed after its
		// commitment.)
		let committed = height(&server);
		mine_to(&shared, committed + REVEAL_FROM - 1);
		let at = mined(&naming(2, reveal));
		let guard = chained(&shared);
		assert_eq!(guard.chain.names().record(&alice.name), Some(alice));
		assert!(guard.chain.outputs().record(position).is_none());
		// (The state is the last block's: the miner may have made
		// another before it was told to stop.)
		assert!(guard.chain.height() >= at);
		let id = guard.chain.best();
		let header = *guard.chain.header(&id).unwrap();
		let (outputs, names) = (guard.chain.outputs().root(), guard.chain.names().root());
		assert_eq!(header.state, chain::state_of(&outputs, &names));
		drop(guard);
		let line = format!(
			"] Name 'alice' registered: owner {}, value {}",
			display::hex(&key.hash()[..8]),
			crate::address::short(&[3; 32])
		);
		assert!(wait_long(|| log().contains(&line)), "{}", log());
		// Once the store has them, none of it is in mind: and a node
		// that starts from that store has the name. (A copy of the
		// store is read, as this node has its own open.)
		let in_mind = || chained(&shared).chain.in_mind();
		assert!(wait_long(|| in_mind() == (0, 0)), "{:?}", in_mind());
		assert_eq!(
			chained(&shared).chain.names().record(&alice.name),
			Some(alice)
		);
		let copy = dir.join("copy");
		let read = || {
			copied(&server, &copy)?;
			let (store, kept) = opened_copy(&copy, &network)?;
			let loaded = chain::load(&store, kept.state(), network, None).ok()?;
			Some((
				loaded.chain.height(),
				loaded.chain.names().record(&alice.name),
			))
		};
		// Of the node's height, which is `at` or more: the miner may
		// have made another block, or more, before it was told to stop.
		let stored = || read() == Some((height(&server), Some(alice)));
		assert!(wait_long(stored), "{:?} at {}", read(), height(&server));
		assert!(height(&server) >= at);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_begun() {
		// A node that is started when the chain is far on begins from
		// the chain's proof: here two blocks under the best header,
		// when it is more than four behind. It asks for the headers,
		// that block and the outputs after it, checks the one proof,
		// and applies no block before. The two after, it applies: and
		// then follows as any node does.
		let dir = fresh("server_chain_begun");
		let network = network(time::now() / 1000);
		let node = |name: &str, seeds: &[SocketAddr], mine: bool, proofs: Arc<Stamped>| {
			let dir = dir.join(name);
			fs::create_dir_all(&dir).unwrap();
			let mut config = local();
			(config.peers, config.no_mine) = (seeds.to_vec(), !mine);
			(config.sync_point, config.sync_behind) = (2, 4);
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			server.proofs = Some(proofs);
			let opened = server.open().unwrap();
			let addr = opened.listener.local_addr().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers }, addr)
		};
		let (miner, _mining, addr) = node("miner", &[], true, Stamped::new(true));
		assert!(wait_long(|| height(&miner) >= 6));
		// The miner waits, so that its last block is the same one
		// while the other begins.
		chained(&miner.chain().unwrap()).mining = false;
		let from = height(&miner);
		let checks = Stamped::new(true);
		let (follower, _following, _) = node("follower", &[addr], false, checks.clone());
		let base = |server: &Server| chained(&server.chain().unwrap()).chain.base();
		assert!(wait_long(|| height(&follower) == from));
		assert_eq!((base(&follower), base(&miner)), (from - 2, 0));
		assert_eq!(block_at(&follower, from), block_at(&miner, from));
		assert_eq!(block_at(&follower, 1), block_at(&miner, 1));
		assert_eq!(checks.checks.load(Ordering::Relaxed), 3);
		let root = |server: &Server| chained(&server.chain().unwrap()).chain.outputs().root();
		assert_eq!(root(&follower), root(&miner));
		// It has the block that it began from and those after, and
		// none before.
		let has = |at: u32| {
			let id = block_at(&follower, at).unwrap();
			chained(&follower.chain().unwrap())
				.chain
				.body(&id)
				.is_some()
		};
		assert!(has(from) && has(from - 1) && has(from - 2));
		assert!(!has(from - 3) && !has(1));
		// It tells of it: after its chain is there, so the line is
		// waited for.
		let told = || fs::read_to_string(dir.join("follower").join("main.log")).unwrap();
		let begun = || told().contains("] Chain begun from the proof of block ");
		assert!(wait_long(begun), "{}", told());
		// And it goes on with the miner: which makes two blocks more and
		// stops, however long this node is in taking them. (Were it let
		// mine until this node was seen to have two, it might by then be
		// many blocks on, where the machine is slow: and this node, far
		// behind again, would rightly begin again from a later proof.)
		mine_to(&miner.chain().unwrap(), from + 2);
		assert!(wait_long(|| height(&follower) == from + 2));
		let last = height(&miner);
		assert_eq!(block_at(&follower, last), block_at(&miner, last));
		let began = base(&follower);
		assert_eq!((began, root(&follower)), (from - 2, root(&miner)));
		// What it began from is in its store: a node that starts with
		// that store is where this one is, with no proof checked
		// again. (A copy of the store is read, as this node has its
		// own open.)
		let copy = dir.join("copy");
		let read = || {
			copied(&follower, &copy)?;
			let (store, kept) = opened_copy(&copy, &network)?;
			let proofs = Some(Stamped::new(true) as Arc<dyn Proofs>);
			let loaded = chain::load(&store, kept.state(), network, proofs).ok()?;
			Some((
				loaded.chain.height(),
				loaded.chain.base(),
				loaded.chain.best(),
				loaded.chain.outputs().root(),
			))
		};
		let ours = (last, began, block_at(&miner, last).unwrap(), root(&miner));
		assert!(wait_long(|| read() == Some(ours)), "{:?}", read());
		// The outputs that it began from came piece by piece and were
		// kept as they came: none of them is in mind, nor anything
		// else that the store has.
		let in_mind = || chained(&follower.chain().unwrap()).chain.in_mind();
		assert!(wait_long(|| in_mind() == (0, 0)), "{:?}", in_mind());
		assert_eq!(root(&follower), root(&miner));
		let _ = fs::remove_dir_all(&dir);
	}

	/// A block after the last of `chain`, which pays what it is given
	/// to a key of the tests, with its work done: taken into `chain`.
	fn grown(chain: &mut Chain, time: u64) -> chain::Block {
		let reward = Transaction {
			inputs: Vec::new(),
			outputs: vec![Output {
				key: [1; 32],
				amount: chain::subsidy(chain.height() + 1),
				memo: [0; MEMO],
			}],
			operations: Vec::new(),
			..Transaction::default()
		};
		let mut block = chain.build(vec![reward], time, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain.take_header(&block.header, time).unwrap();
		assert_eq!(chain.take_body(&id, block.body.clone()), Ok(true));
		block
	}

	#[test]
	fn server_chain_begun_named() {
		// A node that begins from the chain's proof is given the
		// names with the outputs, and keeps them as they come: it has
		// the names that were registered before the block that it
		// begins from, none of them in mind, and a node that starts
		// from its store has them.
		let dir = fresh("server_chain_begun_named");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let node = |name: &str, seeds: &[SocketAddr], mine: bool| {
			let dir = dir.join(name);
			fs::create_dir_all(&dir).unwrap();
			let mut config = local();
			(config.peers, config.no_mine) = (seeds.to_vec(), !mine);
			(config.sync_point, config.sync_behind) = (2, 4);
			config.mine_to = Some(key.hash());
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			server.proofs = Some(Stamped::new(true));
			let opened = server.open().unwrap();
			let addr = opened.listener.local_addr().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers }, addr)
		};
		let (miner, _mining, addr) = node("miner", &[], true);
		let shared = miner.chain().unwrap();
		assert!(wait_long(|| height(&miner) >= 2));
		chained(&shared).mining = false;
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: key.hash(),
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		// A transaction that spends what the block of the height
		// `spent` paid the miner, and has `operation`: given to the
		// miner, and mined.
		let mined = |spent: u32, operation: Op| {
			let position = u64::from(spent) - 1;
			let named = [(commitment(&key.hash(), chain::subsidy(spent)), position)];
			let operations = vec![operation];
			let id = Transaction::id_with(&named, &[], &operations);
			let transaction = Transaction {
				inputs: vec![Input {
					key,
					amount: chain::subsidy(spent),
					position,
					signature: secret.sign(position as u32, &id),
				}],
				outputs: Vec::new(),
				operations,
				..Transaction::default()
			};
			assert_eq!(give(&miner, &transaction), Ok(id));
			assert_eq!(chained(&shared).pool.len(), 1);
			let before = height(&miner);
			mine_to(&shared, before + 1);
			assert!(wait_long(|| chained(&shared).pool.is_empty()));
		};
		let commit = Op::Commit {
			commit: alice.commit(&[8; 32]),
			memo: [6; MEMO],
		};
		mined(1, commit);
		// Where the commitment's output lies: the one output of no
		// amount.
		let records = chained(&shared).chain.outputs().records();
		let commitment = records.iter().find(|(_, record)| record.amount == 0);
		let position = commitment.map(|(position, _)| *position).unwrap();
		let reveal = Op::Reveal {
			record: alice,
			salt: [8; 32],
			position,
		};
		// (As many blocks on as a name may be revealed after its
		// commitment.)
		let committed = height(&miner);
		mine_to(&shared, committed + REVEAL_FROM - 1);
		mined(2, reveal);
		let registered = height(&miner);
		assert_eq!(
			chained(&shared).chain.names().record(&alice.name),
			Some(alice)
		);
		// On, until the block that a node would begin from is after
		// the one that registered the name.
		mine_to(&shared, registered + 4);
		let from = height(&miner);
		let (follower, _following, _) = node("follower", &[addr], false);
		let base = |server: &Server| chained(&server.chain().unwrap()).chain.base();
		assert!(wait_long(|| height(&follower) == from));
		assert_eq!((base(&follower), base(&miner)), (from - 2, 0));
		assert!(from - 2 > registered);
		let named = |server: &Server| {
			let shared = server.chain().unwrap();
			let guard = chained(&shared);
			let names = guard.chain.names();
			(
				names.root(),
				names.record(&alice.name),
				names.range(0, u128::MAX),
			)
		};
		assert_eq!(named(&follower), named(&miner));
		assert_eq!(named(&follower).1, Some(alice));
		// It applied no block that has anything of the name.
		let has = |at: u32| {
			let id = block_at(&follower, at).unwrap();
			chained(&follower.chain().unwrap())
				.chain
				.body(&id)
				.is_some()
		};
		assert!(has(from - 2) && !has(registered) && !has(registered - 1));
		// None of the names is in mind: they are in its store, as a
		// node that starts with that store finds them. (A copy of the
		// store is read, as this node has its own open.)
		let in_mind = || chained(&follower.chain().unwrap()).chain.in_mind();
		assert!(wait_long(|| in_mind() == (0, 0)), "{:?}", in_mind());
		assert_eq!(named(&follower), named(&miner));
		let copy = dir.join("copy");
		let read = || {
			copied(&follower, &copy)?;
			let (store, kept) = opened_copy(&copy, &network)?;
			let proofs = Some(Stamped::new(true) as Arc<dyn Proofs>);
			let loaded = chain::load(&store, kept.state(), network, proofs).ok()?;
			let names = loaded.chain.names();
			Some((
				loaded.chain.height(),
				loaded.chain.base(),
				names.root(),
				names.record(&alice.name),
			))
		};
		let ours = (from, from - 2, named(&miner).0, Some(alice));
		assert!(wait_long(|| read() == Some(ours)), "{:?}", read());
		// And it goes on with the miner: which makes two blocks more,
		// and no more than this node is to take without beginning again.
		mine_to(&shared, from + 2);
		assert!(wait_long(|| height(&follower) == from + 2));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_kept() {
		// What is to be kept of the chain is put in the store by the
		// thread that writes, in the order that it was asked, and at
		// once: and a node that starts with that store has the chain.
		let dir = fresh("server_chain_kept");
		let path = dir.join("store");
		let began = time::now() / 1000;
		let network = network(began);
		let mut chain = Chain::new(network);
		let blocks: Vec<chain::Block> = (0..3).map(|_| grown(&mut chain, began)).collect();
		let store = Store::open(&path).unwrap();
		let (updates, queue) = updates(100);
		// It does not wait for the time that the peers are written at.
		let kept = state_in(&dir, network.beginning().id());
		let writer = thread::spawn(move || {
			write(
				(store, kept),
				queue,
				(Duration::from_secs(3600), 0),
				|told| panic!("{}", told),
			)
		});
		for block in &blocks {
			updates.keep(Keep::Header(block.header));
			let packed = body::pack(&Body::of(&block.body), &[]);
			updates.keep(Keep::Body(block.header.id(), packed));
		}
		// The last block's transactions are kept, and then are not.
		updates.keep(Keep::Forget(blocks[2].header.id()));
		drop(updates);
		writer.join().unwrap().unwrap();
		// And with them, transactions that are not the second block's:
		// which are taken out when the node starts.
		let mut store = Store::open(&path).unwrap();
		let kept = state_in(&dir, network.beginning().id());
		let loaded = chain::load(&store, kept.state(), network, None).unwrap();
		assert_eq!(
			(loaded.headers, loaded.bodies, loaded.chain.height()),
			(3, 2, 2)
		);
		let mut txn = store.begin();
		let other = Transaction {
			inputs: Vec::new(),
			outputs: vec![Output {
				key: [2; 32],
				amount: chain::subsidy(2),
				memo: [0; MEMO],
			}],
			operations: Vec::new(),
			..Transaction::default()
		};
		chain::save_body(&mut txn, &blocks[1].header.id(), &Body::of(&[other])).unwrap();
		txn.commit().unwrap();
		drop((loaded, kept));
		drop(store);

		let mut config = local();
		config.listener = "127.0.0.1:0".parse().unwrap();
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		assert_eq!(opened.chain.height(), 1);
		assert_eq!(opened.chain.best(), blocks[0].header.id());
		let told = fs::read_to_string(dir.join("main.log")).unwrap();
		let line = "] Chain state read at height 1. Blocks that do not hold taken out: 1.";
		assert!(told.lines().last().unwrap().ends_with(line), "{}", told);
		// What did not hold is in the store no longer.
		let loaded = chain::load(&opened.store, opened.kept.state(), network, None).unwrap();
		assert!(loaded.bad.is_empty());
		// A node of another network has none of it: it is refused the
		// store, and says so, rather than go on from that chain or
		// write its own beside it.
		drop(loaded);
		drop(opened);
		let mut elsewhere = Server::new(local(), dir.clone(), dir.clone());
		let refused = elsewhere.open().map(|_| ()).map_err(|err| err.code());
		assert_eq!(refused, Err(Code::StoreNetwork));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_unheard() {
		// A message of the chain is heard from a peer that echoes a
		// cookie of this node, and from nobody else: and by a thread
		// that has the chain.
		let dir = fresh("server_chain_unheard");
		let began = time::now() / 1000;
		let network = network(began);
		let mut theirs = Chain::new(network);
		let block = grown(&mut theirs, began);
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let shared = Arc::new(Mutex::new(Chained {
			chain: opened.chain,
			sync: Sync::new(),
			pool: Pool::new(),
			mining: false,
			idle: true,
			aux: crate::auxiliary::Aux::new(crate::auxiliary::NONE),
			consensus: crate::consensus::Consensus::new(Vec::new()),
			relay: None,
			online: None,
			seeds: Vec::new(),
			routed: crate::routed::Routed::new(0),
			relay_key: None,
			handshakes: None,
			aside: Vec::new(),
			asked: std::collections::VecDeque::new(),
			asked_most: crate::server::ASKED_A_MINUTE,
			asked_again: std::collections::HashMap::new(),
			untold: crate::server::Untold::default(),
			invoice_for: crate::wallet::DEFAULT_INVOICE_FOR,
			auto_receive: true,
			resolved: std::collections::HashMap::new(),
			onion: Default::default(),
			publishing: std::collections::HashMap::new(),
			max_names: crate::subname::DEFAULT_MAX_NAMES,
			naming: std::collections::HashMap::new(),
			pool_file: None,
			pool_kept: (0, (0, 0, 0)),
			told: (0, [0; 32]),
			mine_until: None,
		}));
		let (updates, queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: Some(Arc::clone(&shared)),
			debug: false,
			wallet: None,
			served: Arc::default(),
			aloud: Arc::default(),
			serving: None,
			quit: Arc::new(AtomicBool::new(false)),
			timer: Arc::default(),
		};
		// What stands for a node: a socket of this machine.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.set_read_timeout(Some(PATIENCE)).unwrap();
		let from = sender.local_addr().unwrap();
		let received = || {
			let mut datagram = [0u8; 1500];
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			Message::decode(&datagram[..len]).unwrap()
		};
		let tip = |echo| {
			let tip = Message::Tip {
				echo,
				header: block.header,
			};
			tip.encode()
		};
		let known = || chained(&shared).chain.header(&block.header.id()).is_some();
		// From one that is no peer.
		let mut request = Request::new(0, from, 0);
		listener.take(&mut request, &tip([0; 16]));
		assert!(!known());
		assert_eq!(request.kind, Ok("TIP"));
		// From a peer, with an echo that is no cookie of this node.
		let Message::Hello { cookie, .. } = listener.peers.hello(&from, time::now()) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [9; 32],
			echo: cookie,
			cookie: [5; 16],
		};
		listener.take(&mut Request::new(0, from, 0), &ack.encode());
		assert_eq!(listener.peers.len(), 1);
		// It asks the peer for its peers, with a cookie for it: and tells
		// it what its chain is at, at once ([`Sync::greet`]).
		let mut asked = None;
		for _ in 0..2 {
			match received() {
				Message::GetPeers { cookie, echo, .. } => asked = Some((cookie, echo)),
				Message::Tip { .. } => {}
				other => panic!("{:?}", other),
			}
		}
		let Some((cookie, echo)) = asked else {
			panic!("not a GET_PEERS");
		};
		assert_eq!(echo, [5; 16]);
		listener.take(&mut Request::new(0, from, 0), &tip([0; 16]));
		assert!(!known());
		// Nor does a thread that has not the chain hear it, whatever
		// the echo.
		let held = listener.chain.take();
		listener.take(&mut Request::new(0, from, 0), &tip(cookie));
		assert!(!known() && queue.kept().is_empty());
		listener.chain = held;
		// And with one that is: the header is taken, to be kept, and
		// its block is asked for, with the peer's own cookie.
		let mut request = Request::new(0, from, 0);
		listener.take(&mut request, &tip(cookie));
		assert!(known());
		assert_eq!(queue.kept(), [Keep::Header(block.header)]);
		let asked = received();
		let id = block.header.id();
		assert!(
			matches!(&asked, Message::GetParts { echo: [5, ..], id: of, runs, .. } if *of == id && runs[0].0 == 0)
		);
		assert_eq!(request.sent[0].kind, Some("GET_PARTS"));
		let _ = fs::remove_dir_all(&dir);
	}

	/// Proofs that cost what a chain's do, and are of nothing: so many
	/// bytes, made in so long and checked in so long, by the header and
	/// the proof alone, as the chain's are. For a node to be tried under
	/// the load of blocks without a prover.
	struct Padded {
		size: usize,
		makes: Duration,
		checks: Duration,
	}

	impl Proofs for Padded {
		fn make(
			&self,
			_: &Outputs,
			_: &Names,
			before: &Header,
			_: &[Transaction],
			_: Option<&[u8]>,
		) -> Option<Vec<u8>> {
			sleep(self.makes);
			let mut bytes = vec![0u8; self.size];
			for (at, byte) in bytes.iter_mut().enumerate().skip(32) {
				*byte = (at as u32).wrapping_mul(before.height + 7) as u8;
			}
			let hash = crate::blake3::hash(&bytes[32..]);
			bytes[..32].copy_from_slice(&hash);
			Some(bytes)
		}

		fn check(&self, _: &Outputs, _: &Header, header: &Header, _: &Body, proof: &[u8]) -> bool {
			Proofs::verify(self, header, proof) == Some(true)
		}

		fn apart(&self) -> bool {
			true
		}

		fn verify(&self, _: &Header, proof: &[u8]) -> Option<bool> {
			let began = Instant::now();
			let whole = proof.len() == self.size && self.size > 32;
			let held = whole && crate::blake3::hash(&proof[32..])[..] == proof[..32];
			// The time that a chain's proof takes to check, spent as
			// that is: at work.
			let mut spun = [0u8; 32];
			while began.elapsed() < self.checks {
				spun = crate::blake3::hash(&spun);
			}
			Some(held)
		}
	}

	/// A peer of a node, for the trying of it: a socket that says what
	/// a peer says, and times what the node answers.
	struct Probe {
		socket: UdpSocket,
		node: SocketAddr,
		/// The last cookie that the node gave it: the echo of what it
		/// sends.
		theirs: [u8; 16],
		/// The transactions that the node has told it of, the last of
		/// them last.
		told: Vec<Digest>,
	}

	impl Probe {
		/// Makes itself known to the node at `node`, as a node of the
		/// id `id`: with how long the node took to answer its HELLO,
		/// and its GET_PEERS. None, if the node answered neither in a
		/// second.
		fn meet(node: SocketAddr, id: [u8; 32]) -> Option<(Self, Duration, Duration)> {
			let socket = UdpSocket::bind("127.0.0.1:0").ok()?;
			let mut probe = Self {
				socket,
				node,
				theirs: [0; 16],
				told: Vec::new(),
			};
			let hello = Message::Hello {
				id,
				cookie: [1; 16],
			};
			let greeted = probe.ask(&hello, &|message| {
				matches!(message, Message::HelloAck { .. })
			})?;
			let asks = Message::GetPeers {
				id,
				echo: probe.theirs,
				cookie: [2; 16],
			};
			let peers = probe.ask(&asks, &|message| matches!(message, Message::Peers { .. }))?;
			Some((probe, greeted, peers))
		}

		/// Sends `message`, and waits for an answer that `wanted` says
		/// is one, for a second: how long it took to come. What else
		/// the node says meanwhile is taken note of.
		fn ask(
			&mut self,
			message: &Message,
			wanted: &dyn Fn(&Message) -> bool,
		) -> Option<Duration> {
			let began = Instant::now();
			self.socket.send_to(&message.encode(), self.node).ok()?;
			let mut datagram = [0u8; 2048];
			loop {
				let left = Duration::from_secs(1).checked_sub(began.elapsed())?;
				let left = left.max(Duration::from_millis(1));
				self.socket.set_read_timeout(Some(left)).ok()?;
				let Ok((len, from)) = self.socket.recv_from(&mut datagram) else {
					continue;
				};
				let Ok(answer) = Message::decode(&datagram[..len]) else {
					continue;
				};
				if from != self.node {
					continue;
				}
				match &answer {
					Message::HelloAck { cookie, .. } | Message::Pong { cookie, .. } => {
						self.theirs = *cookie;
					}
					Message::Ping { cookie, .. } => {
						let pong = Message::Pong {
							echo: *cookie,
							cookie: [3; 16],
						};
						let _ = self.socket.send_to(&pong.encode(), self.node);
					}
					Message::Have { ids, .. } => {
						self.told.extend(ids);
						let over = self.told.len().saturating_sub(64);
						self.told.drain(..over);
					}
					_ => {}
				}
				if wanted(&answer) {
					return Some(began.elapsed());
				}
			}
		}
	}

	/// The time of day that a line of a log begins with, in
	/// milliseconds.
	fn stamped(line: &str) -> Option<u64> {
		let time = line.get(12..24)?;
		let mut parts = time.split(':').map(|part| part.parse::<u64>().ok());
		let (hours, minutes) = (parts.next()??, parts.next()??);
		let (seconds, millis) = (parts.next()??, parts.next()??);
		Some(((hours * 60 + minutes) * 60 + seconds) * 1000 + millis)
	}

	/// The middle, the ninety-ninth of a hundred, and the most of
	/// `times`, in milliseconds: as it is told.
	fn spread(times: &mut [f64]) -> String {
		if times.is_empty() {
			return String::from("none");
		}
		times.sort_by(|a, b| a.total_cmp(b));
		let at = |part: usize| times[(times.len() * part / 100).min(times.len() - 1)];
		format!(
			"middle {:7.2} ms, 99th {:8.2} ms, most {:8.2} ms",
			at(50),
			at(99),
			at(100)
		)
	}

	#[test]
	#[ignore = "slow: half a minute of the load that a public node bears"]
	fn server_load() {
		// A node under the load of a public one: fifty transactions a
		// second from a peer, a block every two seconds or so with a
		// proof of the size of a chain's, which costs as much to
		// check, and some peers that ask what peers ask and time the
		// answers. What comes of it is printed (--nocapture): and it
		// is held to bounds that are wide, so that a node that has
		// come to do badly under load is found out, and a busy
		// machine is not taken for one.
		//
		//   cargo test --release --lib -- --ignored --nocapture server_load
		const RATE: u64 = 50;
		const SECONDS: u64 = 20;
		const PROBES: usize = 6;
		let dir = fresh("server_load");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let node = |name: &str, seeds: &[SocketAddr], mine: bool| {
			let dir = dir.join(name);
			fs::create_dir_all(&dir).unwrap();
			let mut config = local();
			(config.peers, config.no_mine) = (seeds.to_vec(), !mine);
			config.mine_to = Some(key.hash());
			// (With a log of requests, which is read below.)
			config.request_logs_enabled = true;
			// As a node runs: with the threads that it has by
			// itself, and room for the peers that try it.
			config.threads = NodeConfig::default().threads;
			(config.max_peers_per_host, config.max_peers_per_network) = (16, 64);
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			server.proofs = Some(Arc::new(Padded {
				size: 400 << 10,
				makes: Duration::from_secs(2),
				checks: Duration::from_millis(30),
			}));
			let opened = server.open().unwrap();
			let addr = opened.listener.local_addr().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers }, addr)
		};
		// The source: it mines, a block every two seconds, and is
		// given the transactions.
		let (source, _sourcing, from) = node("source", &[], true);
		let shared = source.chain().unwrap();
		assert!(wait_long(|| height(&source) >= 1));
		let submit = source.console().unwrap().submit.unwrap();
		// What the first block paid, made into an output for each
		// transaction that is to come: sixteen to a key, which signs
		// so many times.
		let count = (RATE * SECONDS) as usize;
		let keys: Vec<Secret> = (0..count.div_ceil(16))
			.map(|at| {
				Secret::new(
					&[(at % 251) as u8 + 1, (at / 251) as u8, 9, 9]
						.repeat(8)
						.try_into()
						.unwrap(),
					PLAIN,
				)
			})
			.collect();
		// (Each output of the one that fans out, and what it leaves for
		// its weight, an input and as many outputs as there are.)
		let given = chain::subsidy(1);
		let fan_fee = crate::pool::MIN_FEE_PER_UNIT * (1 + 3 * count as u64);
		let each = (given - fan_fee) / count as u64;
		let outputs: Vec<Output> = (0..count)
			.map(|at| Output {
				key: keys[at / 16].public().hash(),
				amount: each,
				memo: [0; MEMO],
			})
			.collect();
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), 0)], &outputs);
		let fan = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			outputs,
			..Transaction::default()
		};
		assert_eq!(submit(fan.clone()), Ok(id));
		assert!(wait_long(|| chained(&shared).pool.is_empty()));
		// Where those outputs lie: the transaction is the first of
		// its block.
		let first = {
			let guard = chained(&shared);
			let chain = &guard.chain;
			let has = |height: &u32| {
				let body = chain.at(*height).and_then(|block| chain.body(&block));
				body.is_some_and(|body| begins(&body, &fan, 1))
			};
			let height = (1..=chain.height())
				.find(has)
				.expect("the block that has it");
			chain.next_before(height).unwrap()
		};
		let spends: Vec<Transaction> = (0..count)
			.map(|at| {
				let (secret, position) = (&keys[at / 16], first + at as u64);
				let outputs = vec![Output {
					key: [3; 32],
					amount: each - LEFT,
					memo: [(at % 256) as u8; MEMO],
				}];
				let spent = [(commitment(&secret.public().hash(), each), position)];
				let id = Transaction::id_of(&spent, &outputs);
				Transaction {
					inputs: vec![Input {
						key: secret.public(),
						amount: each,
						position,
						signature: secret.sign(at as u32 % 16, &id),
					}],
					outputs,
					..Transaction::default()
				}
			})
			.collect();
		// The node that is tried: it follows the source.
		let (tried, _trying, at) = node("tried", &[from], false);
		assert!(wait_long(
			|| height(&tried) == height(&source) && height(&tried) >= 2
		));
		let (early, state) = (block_at(&source, 1).unwrap(), block_at(&source, 2).unwrap());
		let began = (height(&source), Instant::now());

		// The peers that try it: each asks one thing every twentieth
		// of a second, of the kinds in turn, and meets the node anew
		// every second, as a node does that has just heard of it.
		let probing = |number: usize| {
			thread::spawn(move || {
				let mut times: Vec<(&'static str, Option<Duration>)> = Vec::new();
				let id = [number as u8 + 100; 32];
				let Some((mut probe, greeted, peers)) = Probe::meet(at, id) else {
					return vec![("HELLO", None)];
				};
				times.extend([("HELLO", Some(greeted)), ("GET_PEERS", Some(peers))]);
				let until = Instant::now() + Duration::from_secs(SECONDS);
				let mut turn = 0u64;
				while Instant::now() < until {
					let asked = Instant::now();
					let (echo, tag) = (probe.theirs, turn + 1);
					let parted = move |message: &Message| matches!(message, Message::Part { tag: of, .. } if *of == tag);
					let runs = vec![(0, 8)];
					match turn % 5 {
						0 => {
							let ping = Message::Ping {
								cookie: [4; 16],
								echo,
							};
							let ponged =
								|message: &Message| matches!(message, Message::Pong { .. });
							times.push(("PING", probe.ask(&ping, &ponged)));
						}
						1 => {
							let asks = Message::GetHeaders {
								echo,
								from: 1,
								count: 4,
							};
							let headed =
								|message: &Message| matches!(message, Message::Headers { .. });
							times.push(("GET_HEADERS", probe.ask(&asks, &headed)));
						}
						2 => {
							let asks = Message::GetParts {
								echo,
								id: early,
								tag,
								runs,
							};
							times.push(("GET_PARTS, of a block", probe.ask(&asks, &parted)));
						}
						3 => {
							let asks = Message::GetState {
								echo,
								block: state,
								piece: crate::message::ROOTS,
								tag,
								runs,
							};
							times.push(("GET_STATE", probe.ask(&asks, &parted)));
						}
						_ => {
							// The transaction that it was last told of:
							// which the node has, unless a block has
							// had it since.
							if let Some(id) = probe.told.pop() {
								let asks = Message::GetParts {
									echo,
									id,
									tag,
									runs,
								};
								times.push((
									"GET_PARTS, of a transaction",
									probe.ask(&asks, &parted),
								));
							}
						}
					}
					if turn % 20 == 19 {
						let met = Probe::meet(at, [(turn % 200) as u8 + 1; 32]);
						times.push(("HELLO", met.as_ref().map(|met| met.1)));
						times.push(("GET_PEERS", met.as_ref().map(|met| met.2)));
					}
					turn += 1;
					sleep(Duration::from_millis(50).saturating_sub(asked.elapsed()));
				}
				times
			})
		};
		let probes: Vec<_> = (0..PROBES).map(probing).collect();

		// The transactions: one every fiftieth of a second, given to
		// the source, which tells the node that is tried.
		let flood = Instant::now();
		let mut refused = 0;
		for (number, spend) in spends.iter().enumerate() {
			let due = flood + Duration::from_millis(number as u64 * 1000 / RATE);
			sleep(due.saturating_duration_since(Instant::now()));
			refused += usize::from(submit(spend.clone()).is_err());
		}
		let flooded = flood.elapsed();
		let times: Vec<(&'static str, Option<Duration>)> = probes
			.into_iter()
			.flat_map(|probe| probe.join().unwrap())
			.collect();
		// And a while for what is on its way to come. A transaction
		// has come to a node that has it in its pool, or has a block
		// that spends what it spends: each spends an output of its
		// own.
		let ids: Vec<Digest> = spends.iter().map(Transaction::id).collect();
		let reached = |server: &Server| {
			let shared = server.chain().unwrap();
			let guard = chained(&shared);
			let chain = &guard.chain;
			let pooled: std::collections::HashSet<Digest> =
				guard.pool.ids(usize::MAX).into_iter().collect();
			let mut spent = std::collections::HashSet::new();
			for height in began.0..=chain.height() {
				let body = chain.at(height).and_then(|block| chain.body(&block));
				spent.extend(body.unwrap_or_default().spent);
			}
			let came = |(id, spend): (&Digest, &Transaction)| {
				pooled.contains(id) || spent.contains(&spend.inputs[0].position)
			};
			ids.iter().zip(&spends).filter(|one| came(*one)).count()
		};
		wait_long(|| reached(&tried) == count && height(&tried) == height(&source));
		chained(&shared).mining = false;
		sleep(Duration::from_millis(500));
		let (came, blocks) = (reached(&tried), height(&source) - began.0);

		// What the logs say: when the source took each transaction
		// and the node that is tried did, and when the one mined each
		// block and the other came to it.
		let log = |name: &str| fs::read_to_string(dir.join(name).join("main.log")).unwrap();
		let (sourced, tried_log) = (log("source"), log("tried"));
		let after = |text: &str, mark: &str| -> std::collections::HashMap<String, u64> {
			let found = text.lines().filter_map(|line| {
				let rest = line.split_once(mark)?.1;
				let word = rest.split([' ', ':', ',']).next()?;
				Some((String::from(word), stamped(line)?))
			});
			found.collect()
		};
		let between = |from: &std::collections::HashMap<String, u64>,
		               to: &std::collections::HashMap<String, u64>|
		 -> Vec<f64> {
			let took = |(what, at): (&String, &u64)| Some(to.get(what)?.saturating_sub(*at) as f64);
			from.iter().filter_map(took).collect()
		};
		let short = |id: &Digest| display::hex(&id[..8]);
		let wanted: std::collections::HashSet<String> = ids.iter().map(short).collect();
		let mut given_at = after(&sourced, "] Transaction ");
		given_at.retain(|id, _| wanted.contains(id));
		let mut relayed = between(&given_at, &after(&tried_log, "] Transaction "));
		// (Of the blocks that were mined under the load: those
		// before it, the node had to come to from nothing.)
		let mut mined_at = after(&sourced, "] Mined block ");
		mined_at.retain(|height, _| height.parse().is_ok_and(|height: u32| height > began.0));
		let mut followed = between(&mined_at, &after(&tried_log, "] Chain is at height "));
		// And what the node that is tried says of its own requests:
		// how long it was about each, by its kind.
		let requests = fs::read_to_string(dir.join("tried").join("request.log")).unwrap();
		let mut about: std::collections::BTreeMap<String, Vec<f64>> = Default::default();
		for line in requests.lines() {
			let mut words = line.get(26..).unwrap_or_default().split(' ');
			let (kind, micros) = (
				words.nth(1),
				line.rsplit(' ').find(|word| word.ends_with("us")),
			);
			let micros = micros.and_then(|word| {
				word.trim_end_matches("us")
					.replace(',', "")
					.parse::<f64>()
					.ok()
			});
			if let (Some(kind), Some(micros)) = (kind, micros) {
				about
					.entry(String::from(kind))
					.or_default()
					.push(micros / 1000.0);
			}
		}

		println!();
		println!(
			"A node under load: {} transactions a second for {} s, with {} peers asking",
			RATE, SECONDS, PROBES
		);
		println!(
			"  given to the source in {:.1} s ({} refused there)",
			flooded.as_secs_f64(),
			refused
		);
		println!(
			"  transactions that the node has, in its pool or a block: {} of {}",
			came, count
		);
		println!(
			"  from the source's taking one to the node's: {} ({} timed)",
			spread(&mut relayed),
			relayed.len()
		);
		println!("  blocks mined meanwhile: {}", blocks);
		println!(
			"  from a block's being mined to the node's being at it: {}",
			spread(&mut followed)
		);
		println!("  what the peers that asked had to wait:");
		let mut kinds: Vec<&str> = times.iter().map(|(kind, _)| *kind).collect();
		kinds.sort();
		kinds.dedup();
		let (mut asked, mut answered, mut worst) = (0, 0, 0.0f64);
		for kind in kinds {
			let of = times.iter().filter(|(of, _)| *of == kind);
			let all = of.clone().count();
			let mut took: Vec<f64> = of
				.filter_map(|(_, took)| Some(took.as_ref()?.as_secs_f64() * 1000.0))
				.collect();
			println!(
				"    {:28} {:5} asked, {:5} answered: {}",
				kind,
				all,
				took.len(),
				spread(&mut took)
			);
			// (A transaction that a block has had is in the pool no
			// longer, and is not given: that is no answer wanting.)
			if !kind.ends_with("transaction") {
				asked += all;
				answered += took.len();
				let at = (took.len() * 99 / 100).min(took.len().saturating_sub(1));
				worst = worst.max(took.get(at).copied().unwrap_or_default());
			}
		}
		println!("  how long the node was about each request, as it says:");
		for (kind, took) in &mut about {
			println!("    {:28} {:6}: {}", kind, took.len(), spread(took));
		}
		println!();

		// The bounds: wide of what a node does that does well.
		// (And wider, of how long things take, in a build that counts
		// what the tests run, where everything takes longer: it is run
		// there for what it runs.)
		let slow = if cfg!(coverage) { 20.0 } else { 1.0 };
		assert_eq!(refused, 0, "the source refused transactions");
		assert!(
			flooded < Duration::from_secs(SECONDS + 5),
			"the source was slow to take them"
		);
		assert!(
			came * 100 >= count * 99,
			"{} of {} came to the node",
			came,
			count
		);
		assert_eq!(
			height(&tried),
			height(&source),
			"the node is not at the source's last block"
		);
		assert!(blocks >= (SECONDS / 4) as u32, "{} blocks", blocks);
		let ninety_ninth = |times: &[f64]| times[(times.len() * 99 / 100).min(times.len() - 1)];
		assert!(
			relayed.len() * 10 >= count * 9,
			"{} transactions timed",
			relayed.len()
		);
		assert!(
			ninety_ninth(&relayed) < 500.0 * slow,
			"transactions were long in coming"
		);
		assert!(
			!followed.is_empty() && ninety_ninth(&followed) < 750.0 * slow,
			"blocks were long in coming"
		);
		assert!(
			answered * 100 >= asked * 95,
			"{} of {} answered",
			answered,
			asked
		);
		assert!(worst < 250.0 * slow, "an answer took {} ms", worst);
		let _ = fs::remove_dir_all(&dir);
	}
}
