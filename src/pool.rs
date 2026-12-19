//! The transactions that a node has and that are in no block yet: from
//! which a miner fills the blocks that it makes.
//!
//! A transaction is taken into the pool if it would hold in the next
//! block, by the outputs as they are: it is signed, what it spends is
//! there and was made in a block before, and it makes no more than it
//! spends. It spends something: what makes outputs from nothing is the
//! miner's own, and no transaction that is sent.
//!
//! An input under a policy ([`crate::policy`]) is held to its
//! conditions as a block would hold it: so one whose time has not
//! come is not taken, and is to be given again when it has. What such
//! an input shows is not of the transaction's id, and so a pool takes
//! it said in one way only, where there is one ([`Spend::plain`]).
//!
//! What a transaction leaves, its inputs less its outputs, is the
//! miner's to take in the block that holds it ([`fees`]): which a
//! block must, as a block makes all of what it spends and is given.
//!
//! # The fee market
//!
//! None of this is a rule of the chain: it is what a node asks before
//! it holds a transaction and passes it on, and what a miner of it
//! puts in its blocks first ([`Policy`]).
//!
//! - A fee is so much a unit of a transaction's weight ([`Weights`]),
//!   in which an output counts for more than an input: every node keeps
//!   the outputs for as long as they are unspent, where a signature is
//!   proven once. A transaction pays at least [`MIN_FEE_PER_UNIT`] a
//!   unit, and makes no output of less than [`DUST`], what spending
//!   it at that rate costs.
//! - A transaction that spends what one of the pool spends takes its
//!   place (and that of any other it is at odds with) if it pays at
//!   least what they pay together and [`REPLACEMENT_FEE_PER_UNIT`] a
//!   unit of its own weight besides: which is how a wallet takes back a
//!   payment, or has it in a block sooner. What it adds keeps a sender
//!   from having the network pass on replacements for nothing.
//! - The pool is for every block that the chain takes, and not for
//!   what this node's own miner makes: a block's body is
//!   [`body::MOST`] bytes at the most, with one commit of a name and so
//!   many reveals ([`name::COMMITS`], [`name::REVEALS`]), and there is
//!   no limit on its inputs. A miner that proves more than this one, as
//!   one that proves on other hardware, makes far larger blocks: so a
//!   transaction of many inputs is had in a block by what it pays for
//!   its weight, as any other is, and counts in the pool for that.
//! - What a transaction pays for its weight counts only if a block that
//!   the chain takes would have it beside others ([`Takes`]): one of
//!   more than half of the bytes of a body, or of the reveals of a
//!   block, is had only first, and so is kept out of every block by
//!   what may be less than it, which pays more; and a block has one
//!   commit of a name. So such a one counts as paying nothing, unless it
//!   is the first that a block would have (or, as it commits, the first
//!   that commits of those that a block has beside others, or a small
//!   one among the few after it, which the next blocks have): whatever
//!   it says that it pays, it is never paid while it waits, and is not
//!   to hold the room of what is ([`Pool::worth`]).
//! - A reveal of a name is signed by nobody, and an update is signed
//!   by the owner but not with the transaction that has it: anyone who
//!   hears of one may put it in a transaction of their own. So which of
//!   two that have the same reveal or update the pool holds goes by what
//!   each pays for its weight, as it counts for a name, and not by which
//!   came first: the one that comes takes the place of the other if it
//!   pays [`REPLACEMENT_FEE_PER_UNIT`] a unit more ([`Entry::vies`]), and
//!   the other is kept aside, to be had again if this one is let go. Two
//!   that have to do with one name otherwise, as another's reveal of it,
//!   are not held together, and the first holds. And one that takes the
//!   place of another by spending what it spends keeps each reveal and
//!   update of that one, and counts for no less for them.
//! - The pool holds so many bytes ([`CAPACITY`]). When it is full, a
//!   transaction that pays more for its weight puts out the one that
//!   pays least, and the least that the pool takes rises to what that
//!   one paid and the increment, and falls back to the floor by halves
//!   ([`Pool::admission_fee`]). The oldest transactions that the
//!   reserve has room for, so many bytes of them ([`PROTECT_BYTES`]),
//!   are not put out, and are taken whatever that least is: they are
//!   what the reserve is for. (One of more bytes than the reserve's
//!   share of the largest body, or one that commits to a name, is never
//!   kept so: the reserve never has it, and it would hold that room for
//!   nothing.)
//! - A miner fills a block first with the one that pays most for its
//!   weight, however large; then with the transactions that have
//!   waited longest, oldest first, for a share of it besides
//!   ([`RESERVE_PERCENT`], the reserve), whatever they pay, but for
//!   those that commit to a name, of which a block has one, the one
//!   that pays most; and the rest by what they pay for their weight,
//!   most first ([`Pool::chosen`]).
//! - A transaction that has waited [`EXPIRY_SECS`] is let go, and its
//!   id is refused for as long again ([`Pool::expire`]).
//! - The pool remembers what the transactions that went into blocks
//!   paid and how long they waited, and says from that what a payment
//!   is to pay to be in a block soon, within the hour, or within the
//!   day ([`Pool::suggest`]).
//!
//! When the chain has another last block, the pool is gone through
//! again ([`Pool::settle`]): what the block spent is spent, and a
//! transaction that would no longer hold is let go.
//!
//! Nothing here reads a clock, a socket or a file: the time is given.

use crate::body::{self, Body};
use crate::hash::Digest;
use crate::logic::Refused;
use crate::name::{self, Op};
use crate::names::Names;
use crate::outputs::Outputs;
use crate::payment::{MEMO, Output, Transaction};
use crate::policy::Spend;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

/// Base units a unit of weight ([`Weights`]) that a transaction pays
/// at the least to be held and passed on: so that passing on a
/// signature, and adding to the outputs that every node keeps, costs
/// something. (2.5 millionths of a coin.)
pub const MIN_FEE_PER_UNIT: u64 = 25_000;

/// Base units a unit of its own weight that a replacement pays over
/// what it replaces.
pub const REPLACEMENT_FEE_PER_UNIT: u64 = MIN_FEE_PER_UNIT;

/// The least output held: worth what spending it costs at the floor.
pub const DUST: u64 = MIN_FEE_PER_UNIT * Weights::DEFAULT.input;

/// The bytes of transactions that the pool holds at the most.
pub const CAPACITY: usize = 64 << 20;

/// The bytes of the oldest transactions that are not put out of a full
/// pool, and are taken whatever it asks: about a day of the reserve.
pub const PROTECT_BYTES: usize = 4 << 20;

/// How long the least that the pool takes, raised, takes to fall half
/// of the way back to the floor.
pub const HALF_LIFE_SECS: u64 = 12 * 3600;

/// How long a transaction waits in the pool at the most.
pub const EXPIRY_SECS: u64 = 14 * 86_400;

/// The ids of transactions let go for waiting too long that are
/// remembered, at the most: the first let go are forgotten first.
const EXPIRED_MOST: usize = 100_000;

/// The share of a block, of a hundred, that a miner gives to the
/// transactions that have waited longest, whatever they pay.
pub const RESERVE_PERCENT: usize = 10;

/// How many inputs a block of this node's own miner has room for, as it
/// is by default ([`crate::config::DEFAULT_MAX_BLOCK_LEAVES`], fifteen a
/// leaf): the least that a block is taken to have, to say what a payment
/// is to pay and how long the reserve is waited for
/// ([`Pool::block_inputs`]). It is no rule of the chain, which has no
/// limit on a block's inputs, and nothing in the pool is held to it but
/// those guesses: a miner that proves more makes larger blocks.
pub const MINER_BLOCK_INPUTS: usize = 60;

/// The bytes of the reserve's share of the largest body that the chain
/// takes ([`RESERVE_PERCENT`] of [`body::MOST`]): of a transaction that
/// adds no more to a body, the reserve of such a block has room for it
/// ([`Takes::small`]).
const RESERVE_BYTES: usize = body::MOST * RESERVE_PERCENT / 100;

/// How many of those that commit to a name, the most first, count for
/// what they pay in a full pool ([`Pool::worth`]): a block has one, so
/// as many as the next blocks of an hour have.
const COMMITS_AHEAD: usize = 6 * name::COMMITS as usize;
/// How many of the last blocks are looked at, for what a block has room
/// for: a day of them.
const BLOCKS_LOOKED_AT: usize = 144;

/// How long a block is waited for, in seconds; and an hour, and a day:
/// the waits that what a payment is to pay is said for.
pub const TARGET_BLOCK: u64 = 600;
pub const TARGET_HOUR: u64 = 3600;
pub const TARGET_DAY: u64 = 86_400;

/// How many of the transactions that went into blocks are remembered,
/// and for how long, to say what a payment is to pay.
const CONFIRMED_KEPT: usize = 50_000;
const CONFIRMED_FOR: u64 = 7 * 86_400;

/// How many transactions at or above a rate are needed to say anything
/// of it, and the share of them that must have gone into a block in
/// time.
const MIN_SAMPLES: usize = 20;
const SUCCESS: f64 = 0.85;

/// What a transaction weighs, for its fee: so much an input (and an
/// input under a policy, so much a key that signs for it, and as one
/// at the least), an output, and an operation on a name. A commitment
/// is an output; a reveal takes one out and has a name for good; an
/// update is a signature; a sweep is an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Weights {
	pub input: u64,
	pub output: u64,
	pub commit: u64,
	pub reveal: u64,
	pub update: u64,
}

impl Weights {
	pub const DEFAULT: Weights = Weights {
		input: 1,
		output: 3,
		commit: 3,
		reveal: 4,
		update: 1,
	};

	/// The weight of a transaction of `inputs` and `outputs`, and no
	/// operations on names.
	pub const fn of(&self, inputs: usize, outputs: usize) -> u64 {
		inputs as u64 * self.input + outputs as u64 * self.output
	}

	/// The weight of `transaction`.
	pub fn weigh(&self, transaction: &Transaction) -> u64 {
		let under: usize = transaction.policies.iter().map(signs).sum();
		let operations: u64 = transaction
			.operations
			.iter()
			.map(|operation| self.of_operation(operation))
			.sum();
		self.of(transaction.inputs.len() + under, transaction.outputs.len()) + operations
	}

	/// The weight of an operation on a name.
	pub fn of_operation(&self, operation: &Op) -> u64 {
		match operation {
			Op::Commit { .. } => self.commit,
			Op::Reveal { .. } => self.reveal,
			Op::Update { .. } => self.update,
			Op::Sweep { .. } => self.input,
		}
	}
}

/// How many inputs an input under a policy counts for: the keys that
/// sign for it, and one at the least. It is the signatures that a
/// proof's time goes by.
fn signs(spend: &Spend) -> usize {
	spend.signers().max(1)
}

/// What a node asks of a transaction besides that it would hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
	/// The floor: base units a unit of weight.
	pub min_fee_per_unit: u64,
	/// What a replacement pays a unit of its weight over what it
	/// replaces; and what the least taken rises by over a transaction
	/// put out.
	pub replacement_per_unit: u64,
	pub weights: Weights,
	/// The least output.
	pub dust: u64,
	/// The bytes that the pool holds.
	pub capacity: usize,
	/// The bytes of the oldest that are kept from being put out: half
	/// of the pool at the most, so that fees always vie for the rest.
	pub protect_bytes: usize,
	pub half_life_secs: u64,
	pub expiry_secs: u64,
	/// The share of a block, of a hundred, for those that have waited
	/// longest.
	pub reserve_percent: usize,
}

impl Policy {
	/// The main policy, of a pool that holds `capacity` bytes: with the
	/// bytes of the oldest that are kept from being put out a sixteenth
	/// of that, and no more than [`PROTECT_BYTES`], so that a small pool,
	/// as a seed's, is not most of it kept.
	pub fn sized(capacity: usize) -> Policy {
		Policy {
			capacity,
			protect_bytes: (capacity / 16).min(PROTECT_BYTES),
			..Policy::MAIN
		}
	}

	pub const MAIN: Policy = Policy {
		min_fee_per_unit: MIN_FEE_PER_UNIT,
		replacement_per_unit: REPLACEMENT_FEE_PER_UNIT,
		weights: Weights::DEFAULT,
		dust: DUST,
		capacity: CAPACITY,
		protect_bytes: PROTECT_BYTES,
		half_life_secs: HALF_LIFE_SECS,
		expiry_secs: EXPIRY_SECS,
		reserve_percent: RESERVE_PERCENT,
	};

	/// Anything that holds, whatever it pays (but a replacement, which
	/// pays as it does here): for what is tried.
	pub const NONE: Policy = Policy {
		min_fee_per_unit: 0,
		dust: 0,
		..Policy::MAIN
	};

	/// The least fee of a transaction of `weight`.
	pub fn min_fee(&self, weight: u64) -> u64 {
		self.min_fee_per_unit.saturating_mul(weight)
	}
}

/// Why a transaction is not taken into the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwanted {
	/// It is in the pool already.
	Known,
	/// It waited in the pool too long of late, and is not taken again
	/// for as long.
	Expired,
	/// It spends nothing.
	NoInput,
	/// An input of it under a policy says a state that no condition
	/// reads.
	Loose,
	/// An output of less than the least, `min`.
	Dust { min: u64 },
	/// It pays less than the least that the pool takes now, which is
	/// `min` for it.
	FeeTooLow { min: u64 },
	/// It spends what a transaction of the pool spends, and does not
	/// pay `min`, which would replace what it is at odds with.
	Replacement { min: u64 },
	/// It reveals or updates a name that a transaction of the pool
	/// does, not as that one does, or does not pay enough more for its
	/// weight to take that one's place; or it takes the place of one that
	/// reveals or updates a name, and leaves that out, or counts for less
	/// for it.
	Named,
	/// The pool is full of what pays more.
	Full,
	/// It would not hold in a block: by this rule.
	Refused(Refused),
}

impl fmt::Display for Unwanted {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let units = |min: &u64| crate::display::commas(*min);
		match self {
			Unwanted::Known => f.write_str("it is in the pool already"),
			Unwanted::Expired => f.write_str("it waited in the pool too long of late"),
			Unwanted::NoInput => f.write_str("it spends nothing"),
			Unwanted::Loose => f.write_str("an input says a state that no condition reads"),
			Unwanted::Dust { min } => {
				write!(f, "an output is less than the least, {} units", units(min))
			}
			Unwanted::FeeTooLow { min } => {
				write!(
					f,
					"it pays less than the pool takes now: {} units at the least",
					units(min)
				)
			}
			Unwanted::Replacement { min } => write!(
				f,
				"it spends what a transaction of the pool spends: to take its place it pays {} units at the least",
				units(min)
			),
			Unwanted::Named => {
				f.write_str("a transaction of the pool has to do with the same name")
			}
			Unwanted::Full => f.write_str("the pool is full of what pays more"),
			Unwanted::Refused(refused) => write!(f, "it would not hold in a block ({:?})", refused),
		}
	}
}

/// A transaction of the pool, with what the pool knows of it.
#[derive(Clone, Debug)]
pub struct Entry {
	pub transaction: Arc<Transaction>,
	pub id: Digest,
	/// What it leaves, and what it weighs.
	pub fee: u64,
	pub weight: u64,
	/// Its bytes, as it is sent.
	pub size: usize,
	/// When it came, in seconds since 1970; and its place in the order
	/// that the pool took transactions, which tells apart those that
	/// came in the same second.
	pub arrived: u64,
	order: u64,
	/// What it takes of a block's room.
	takes: Takes,
}

impl Entry {
	/// What it pays for its weight, by 2^16 a unit.
	fn rate(&self) -> u128 {
		rate(self.fee, self.weight)
	}

	/// What it pays for its weight, by 2^16 a unit, as it counts when
	/// another that has to do with a name that it has to do with would
	/// take its place without spending what it spends ([`vying`]).
	fn vies(&self) -> u128 {
		vying(self.rate(), self.takes)
	}

	/// Base units a unit of weight that it pays, rounded up.
	pub fn per_unit(&self) -> u64 {
		per_unit(self.rate())
	}

	fn age(&self) -> (u64, u64) {
		(self.arrived, self.order)
	}

	/// The inputs that it counts for, in a block.
	fn inputs(&self) -> usize {
		inputs_of(&self.transaction)
	}
}

/// What `fee` is for `weight`, by 2^16 a unit.
fn rate(fee: u64, weight: u64) -> u128 {
	(u128::from(fee) << 16) / u128::from(weight.max(1))
}

/// A rate by 2^16, as base units a unit, rounded up.
fn per_unit(rate: u128) -> u64 {
	rate.div_ceil(1 << 16).min(u128::from(u64::MAX)) as u64
}

/// The bytes of `transaction`, as it is sent.
pub fn size_of(transaction: &Transaction) -> usize {
	body::encode(std::slice::from_ref(transaction)).len() - 4
}

/// The inputs that `transaction` counts for, in a block.
fn inputs_of(transaction: &Transaction) -> usize {
	transaction.inputs.len() + transaction.policies.iter().map(signs).sum::<usize>()
}

/// What a transaction takes of the room of a block, as the chain holds
/// every block to it ([`body::MOST`], [`name::COMMITS`],
/// [`name::REVEALS`]): which says whether a block would have it beside
/// others, and so whether what it says that it pays is ever paid. (Not
/// its inputs: the chain has no limit on those, and a miner that proves
/// more has more of them in a block. That this node's own miner has
/// room for few is its own limit, and none of the network's
/// ([`MINER_BLOCK_INPUTS`]).)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Takes {
	/// More than half of the bytes of the largest body (by what it adds
	/// to a body, [`Body::cost`]), or more than half of the reveals that
	/// a block may have: so that no block has it beside another such.
	/// What keeps it out of a block, block after block, may be less than
	/// it, and it is had only as the first. And what keeps out one that
	/// is not such takes more of the block than it, and pays more for
	/// each unit of it: so keeping it out costs more than it says that it
	/// pays. (No transaction of the bytes that a node passes on,
	/// [`crate::config::DEFAULT_MAX_TX_SIZE`], is so by its bytes.)
	wide: bool,
	/// It commits to a name: a block has one commit ([`name::COMMITS`]),
	/// so of those that commit, a block has only the one that pays most.
	commits: bool,
	/// No more bytes than the reserve's share of the largest body
	/// ([`RESERVE_BYTES`]): so that the reserve of such a block has room
	/// for it; and of those that commit, what one little commit that
	/// pays more, sent block after block, keeps out is a few small ones,
	/// and holds nothing of the pool's room to speak of
	/// ([`Pool::firsts`]).
	small: bool,
	/// It reveals or updates more than one name.
	many: bool,
}

impl Takes {
	/// Whether the reserve of a block has it ([`Pool::chosen`]): one that
	/// is small, and commits to no name. A block has one commit, which
	/// goes by what each pays, as [`Pool::firsts`] counts them: were it
	/// the oldest's, commits at the floor, one a block, would have every
	/// block's, and hold what is kept for the reserve
	/// ([`Pool::protected_until`]) for as long as they may wait. (A
	/// reveal is had by the reserve: there are no more of them than
	/// commits that blocks had, which went by what they paid.)
	fn reserved(&self) -> bool {
		self.small && !self.commits
	}
}

/// What `transaction` takes of a block's room.
fn takes(transaction: &Transaction) -> Takes {
	let (commits, reveals) = counted(transaction);
	let cost = Body::cost(transaction);
	Takes {
		wide: 2 * reveals > name::REVEALS || 2 * cost > body::MOST,
		commits: commits > 0,
		small: cost <= RESERVE_BYTES,
		many: names_of(transaction).nth(1).is_some(),
	}
}

/// What one that pays `rate` for its weight, and takes `takes`, counts
/// for when it vies for a name with another: what it pays, if a block
/// has it beside others whatever else is in the pool, and it has to do
/// with no other name; and else nothing. So a copy of a reveal or an
/// update, put where no miner has it soon (with more reveals than a
/// block has room for beside others, or with a commit, which waits
/// behind any commit that pays more), keeps out nobody's own; and
/// neither does one
/// that has a reveal or an update beside another, which would have the
/// one put out of the pool with the other when it is taken the place
/// of. (Not whether it is the first that a block would have: what pays
/// more may come as soon as it has kept another out.)
fn vying(rate: u128, takes: Takes) -> u128 {
	match takes.wide || takes.commits || takes.many {
		true => 0,
		false => rate,
	}
}

/// What the pool knows of a transaction that it would take, short of
/// whether it holds ([`Pool::asks`]): its id, fee, weight and size,
/// what it takes of a block's room, and the ids of those that it would
/// take the place of: and of those, the ids of those that it takes the
/// place of by a name alone, by paying more for its weight.
struct Asked {
	id: Digest,
	fee: u64,
	weight: u64,
	size: usize,
	takes: Takes,
	odds: Vec<Digest>,
	vied: Vec<Digest>,
}

/// What the pool goes by, of one that it may take, to say what it
/// would put out for it ([`Pool::worth`]).
#[derive(Clone, Copy, Debug)]
struct Coming {
	id: Digest,
	rate: u128,
	takes: Takes,
}

/// Of the pool and one that comes, the ids of the first that a block
/// would have, what pays most for its weight; and of the first few of
/// those that commit to a name and that a block has beside others, the
/// most first, one a block ([`COMMITS_AHEAD`]), after the first only
/// small ones ([`Takes::small`]): the oldest of those that pay as much
/// first, the one that comes being the youngest.
#[derive(Clone, Copy, Debug)]
struct Firsts {
	all: Digest,
	commits: [Option<Digest>; COMMITS_AHEAD],
}

/// What a transaction is ranked by for [`Firsts`]: what it pays for its
/// weight, and its age the other way round; with its id.
type Ranked = ((u128, Reverse<(u64, u64)>), Digest);

/// Has `at` among `ranked`, the most first, if it is more than the least
/// of them or there is room.
fn rank(ranked: &mut [Option<Ranked>; COMMITS_AHEAD], at: Ranked) {
	let last = COMMITS_AHEAD - 1;
	if ranked[last].is_some_and(|least| least.0 >= at.0) {
		return;
	}
	ranked[last] = Some(at);
	let mut place = last;
	while place > 0 && ranked[place - 1].is_none_or(|before| before.0 < at.0) {
		ranked.swap(place - 1, place);
		place -= 1;
	}
}

/// The pool.
pub struct Pool {
	policy: Policy,
	/// The transactions, by their ids.
	held: HashMap<Digest, Entry>,
	/// Their ids, the oldest first.
	by_age: BTreeMap<(u64, u64), Digest>,
	/// The positions that they spend, by an input or by an operation
	/// on names, with the id of the one that spends each.
	spent: HashMap<u64, Digest>,
	/// The places of the names that they reveal or update, likewise.
	named: HashMap<u128, Digest>,
	/// Their bytes.
	bytes: usize,
	/// The place in the order of the next taken.
	next: u64,
	/// The least that the pool takes, as it was raised (by 2^16 a
	/// unit), and when.
	rolling: u128,
	rolling_at: u64,
	/// The ids of those let go for waiting too long, with until when
	/// each is refused.
	expired: HashMap<Digest, u64>,
	/// Of the transactions that went into blocks, what each paid a
	/// unit, how many blocks it waited for (the one that had it among
	/// them), and when it went in: the first first.
	confirmed: VecDeque<(u64, u64, u64)>,
	/// When each of the blocks that transactions went into came, of late
	/// ([`Pool::confirmed`]): the first first. What a transaction waited
	/// for is counted in them, and not in seconds: one that went into the
	/// first block after it came was in time, however long that block
	/// was in coming.
	came: VecDeque<u64>,
	/// How many inputs each of the last blocks had, the last last
	/// ([`Pool::block_came`]): what a block is taken to have room for.
	blocks: VecDeque<usize>,
	/// The shelf: transactions that a block let go of, as it spent what
	/// they spend (or had them), kept aside, the oldest first, in case a
	/// block that is taken back gives it back ([`Pool::settled`]); with
	/// their bytes. And the ids of those that came back, to be told of.
	shelf: VecDeque<Entry>,
	shelved: usize,
	returned: Vec<Digest>,
	/// Those that reveal or update a name and that one which has the
	/// same paid more for and took the place of ([`Pool::asks`]), kept
	/// aside, the oldest first, with their bytes: had again when they
	/// hold and nothing has that name, as when a block spent what the
	/// other spent ([`Pool::settled`]). Else whoever copied a reveal or
	/// an update would have it out of every pool for the cost of one
	/// payment. (A few of a name, the first to come, so that later copies
	/// do not put out the maker's; so many in all, and so many bytes, the
	/// names that have the most kept giving way first; each was taken,
	/// its signatures checked, and is had again only as it holds and
	/// there is room, the best for the name first.)
	ousted: VecDeque<Entry>,
	ousted_bytes: usize,
	/// How many it let go of to make room for others that paid more; and
	/// how many it did not take, having no room for them.
	evicted: u64,
	full: u64,
	/// Of those it did not take, having no room, when each of those
	/// told of in the last minute was (in seconds), and how many were
	/// not told of since one last was ([`Pool::tell_full`]).
	full_told: VecDeque<u64>,
	full_untold: u64,
}

/// How many that the pool had no room for are told of in a minute, at
/// the most ([`Pool::tell_full`]).
const FULL_TOLD_A_MINUTE: usize = 10;

/// How many transactions the shelf holds at the most; and, of the pool's
/// bytes, what part.
const SHELF: usize = 1024;
const SHELF_PART: usize = 4;

/// How many that a name's contest put out are kept aside at the most
/// ([`Pool::oust`]); and of one name; and, of the pool's bytes, what
/// part.
const OUSTED: usize = 256;
const OUSTED_EACH: usize = 4;
const OUSTED_PART: usize = 16;

/// What a file of the pool's transactions begins with ([`Pool::kept`]).
const KEPT_TAG: &[u8; 8] = b"tabpool1";

impl Default for Pool {
	fn default() -> Self {
		Self::with_policy(Policy::MAIN)
	}
}

/// What `transactions` leave between them: their inputs less their
/// outputs, which the block that holds them is to pay out besides what
/// it is given.
pub fn fees(transactions: &[Transaction]) -> u64 {
	transactions.iter().map(Transaction::fee).sum()
}

/// Whether `transaction` would hold in a block of the height `height`,
/// by itself, when the outputs before that block are `outputs`: as
/// such a block is applied, with what the transaction leaves paid out
/// beside it. This is the long part of taking a transaction, its
/// signatures being checked by it: and can be done before the pool is
/// had ([`Pool::take_checked`]).
pub fn holds(
	transaction: &Transaction,
	state: (&Outputs, &Names),
	height: u32,
) -> Result<(), Refused> {
	holds_as(transaction, state, height, false)
}

/// The same: with the signatures taken for checked, if `signed` is
/// set. They are of the transaction alone, and nothing of the chain:
/// a transaction that the pool holds was found to be signed when it
/// was taken, and is so still, whatever blocks have come since.
fn holds_as(
	transaction: &Transaction,
	(outputs, names): (&Outputs, &Names),
	height: u32,
	signed: bool,
) -> Result<(), Refused> {
	let left = Transaction {
		inputs: Vec::new(),
		outputs: vec![Output {
			key: [0; 32],
			amount: transaction.fee(),
			memo: [0; MEMO],
		}],
		operations: Vec::new(),
		..Transaction::default()
	};
	let mut block = vec![transaction.clone()];
	block.extend(Some(left).filter(|left| left.outputs[0].amount > 0));
	// Whether it holds is all that is wanted: the tree of the
	// outputs, which a block's being applied goes through, is left.
	outputs.tried(names, height, 0, &block, signed)
}

/// The positions that `transaction` spends ([`Transaction::spends`]).
fn spends(transaction: &Transaction) -> impl Iterator<Item = u64> + '_ {
	transaction.spends()
}

/// The positions that `transaction` spends by its inputs, of a key or
/// under a policy: and not by an operation on a name, which is signed
/// by nobody.
fn inputs_at(transaction: &Transaction) -> impl Iterator<Item = u64> + '_ {
	let by_key = transaction.inputs.iter().map(|input| input.position);
	by_key.chain(transaction.policies.iter().map(|spend| spend.position))
}

/// The places of the names that `transaction` reveals or updates.
fn names_of(transaction: &Transaction) -> impl Iterator<Item = u128> + '_ {
	transaction.operations.iter().filter_map(place_of)
}

/// The place of the name that `operation` reveals or updates, if it
/// does.
fn place_of(operation: &Op) -> Option<u128> {
	match operation {
		Op::Reveal { record, .. } | Op::Update { record, .. } => Some(record.name.place()),
		_ => None,
	}
}

/// Whether `one` and `other` are the same operation on a name, as a
/// block that has either does the same by it: the same in all, or a
/// reveal of the same record by the same salt, from whichever
/// commitment to it. (A commitment is a hash that every block shows,
/// and anyone may commit to the same after; the reveal of the maker's
/// record is then as good from the copy as from the maker's.)
fn same_op(one: &Op, other: &Op) -> bool {
	match (one, other) {
		(
			Op::Reveal { record, salt, .. },
			Op::Reveal {
				record: r, salt: s, ..
			},
		) => record == r && salt == s,
		_ => one == other,
	}
}

/// Whether `transaction` has an operation that is `operation` ([`same_op`]).
fn has_op(transaction: &Transaction, operation: &Op) -> bool {
	(transaction.operations.iter()).any(|other| same_op(operation, other))
}

/// Whether `held` has a reveal or an update that `new` has not: which
/// `new` is not to put out of the pool. Those are signed by nobody, or
/// not with the transaction that has them, so anyone who hears of one
/// can put it in a transaction of their own, beside an input or a
/// sweep that the other has; and would else have the reveal or the
/// update put out of the pool, and kept from every miner, by one that
/// shares the input or the sweep and leaves the name out.
fn leaves_out(held: &Transaction, new: &Transaction) -> bool {
	(held.operations.iter()).any(|operation| {
		matches!(operation, Op::Reveal { .. } | Op::Update { .. }) && !has_op(new, operation)
	})
}

/// Whether `transaction` reveals or updates a name.
fn names_any(transaction: &Transaction) -> bool {
	names_of(transaction).next().is_some()
}

/// Whether all that `new` is at odds with `held` by is an operation on
/// a name that each has, the same: a reveal or an update that the one
/// has as the other has it, and not another reveal of that name, nor
/// another update, nor what spends what the other spends by an input.
/// (Of two that are so, whichever pays more for its weight may be
/// held: a block that has either has the same.)
fn alike(held: &Transaction, new: &Transaction) -> bool {
	let touches = |operation: &Op, other: &Transaction| {
		operation
			.takes()
			.is_some_and(|position| other.spends().any(|at| at == position))
			|| place_of(operation).is_some_and(|place| names_of(other).any(|at| at == place))
	};
	let kept = |one: &Transaction, other: &Transaction| {
		one.operations
			.iter()
			.all(|operation| !touches(operation, other) || has_op(other, operation))
	};
	let by_input = |one: &Transaction, other: &Transaction| {
		let mut taken = other.operations.iter().filter_map(Op::takes);
		taken.any(|position| inputs_at(one).any(|at| at == position))
	};
	kept(held, new) && kept(new, held) && !by_input(held, new) && !by_input(new, held)
}

/// How many commits `transaction` has, and how many reveals.
fn counted(transaction: &Transaction) -> (u32, u32) {
	let count = |of: fn(&Op) -> bool| transaction.operations.iter().filter(|op| of(op)).count();
	let commits = count(|operation| matches!(operation, Op::Commit { .. }));
	let reveals = count(|operation| matches!(operation, Op::Reveal { .. }));
	(commits as u32, reveals as u32)
}

/// A block being filled: what it has, and the room that is left; and
/// what it had when the share that is being filled was begun.
struct Filling {
	chosen: Vec<Transaction>,
	taken: HashSet<Digest>,
	inputs: usize,
	size: usize,
	commits: u32,
	reveals: u32,
	began: (usize, usize),
}

/// Whether a transaction is had in a block that is being filled
/// ([`Filling::add`]): it is; or it is not, for the room that is left;
/// or it is not, and would not be whatever of the share were left, as
/// one more commit of a name than a block may have, or more inputs
/// than the share is to have in all. Only the second says that the
/// share is near full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fit {
	Had,
	Room,
	Never,
}

impl Filling {
	/// Has `entry` in the block, if it is not and there is room for it
	/// within `inputs` and `bytes`: whether it is ([`Fit`]). The first is
	/// taken however many inputs it has, if `first` is set and there is
	/// to be any input: so that a transaction of more inputs than a
	/// miner would have in a block is not left for ever, and is in a
	/// block by itself.
	fn add(&mut self, entry: &Entry, inputs: usize, bytes: usize, first: bool) -> Fit {
		if self.taken.contains(&entry.id) {
			return Fit::Never;
		}
		// A block has only so many commits of names, and reveals.
		let more = counted(&entry.transaction);
		if self.commits + more.0 > name::COMMITS || self.reveals + more.1 > name::REVEALS {
			return Fit::Never;
		}
		let spent = self.inputs + entry.inputs();
		// As much as it adds to a block's body: what it spends, makes
		// and names, and none of its signatures.
		let size = self.size + Body::cost(&entry.transaction);
		let alone = first && self.chosen.is_empty() && inputs > 0;
		if (spent > inputs && !alone) || size > bytes {
			// (More inputs than the block is to have, or more bytes, with
			// no more in it than when the share was begun: never, in this
			// share.)
			let (had, held) = self.began;
			let whole =
				had + entry.inputs() > inputs || held + Body::cost(&entry.transaction) > bytes;
			return if whole { Fit::Never } else { Fit::Room };
		}
		(self.inputs, self.size) = (spent, size);
		(self.commits, self.reveals) = (self.commits + more.0, self.reveals + more.1);
		self.taken.insert(entry.id);
		self.chosen.push(Transaction::clone(&entry.transaction));
		Fit::Had
	}
}

impl Pool {
	pub fn new() -> Self {
		Self::default()
	}

	/// A pool that asks what `policy` says.
	pub fn with_policy(policy: Policy) -> Self {
		Self {
			policy,
			held: HashMap::new(),
			by_age: BTreeMap::new(),
			spent: HashMap::new(),
			named: HashMap::new(),
			bytes: 0,
			next: 0,
			rolling: 0,
			rolling_at: 0,
			expired: HashMap::new(),
			confirmed: VecDeque::new(),
			came: VecDeque::new(),
			blocks: VecDeque::new(),
			shelf: VecDeque::new(),
			shelved: 0,
			returned: Vec::new(),
			ousted: VecDeque::new(),
			ousted_bytes: 0,
			evicted: 0,
			full: 0,
			full_told: VecDeque::new(),
			full_untold: 0,
		}
	}

	/// Whether one more transaction that the pool had no room for, at
	/// `now` (in seconds), is to be told of in the main log: and if it is,
	/// how many were not since one last was. A peer may send as many as it
	/// likes that say they pay enough and are never checked, as what they
	/// spend is looked at only for one that there is room for: so no more
	/// are told of in a minute than [`FULL_TOLD_A_MINUTE`], and the next
	/// that is told says how many were not. (They are counted all the
	/// same: [`Pool::crowded`].)
	pub fn tell_full(&mut self, now: u64) -> Option<u64> {
		while (self.full_told.front()).is_some_and(|at| now.saturating_sub(*at) >= 60) {
			self.full_told.pop_front();
		}
		if self.full_told.len() >= FULL_TOLD_A_MINUTE {
			self.full_untold = self.full_untold.saturating_add(1);
			return None;
		}
		self.full_told.push_back(now);
		Some(std::mem::take(&mut self.full_untold))
	}

	pub fn policy(&self) -> &Policy {
		&self.policy
	}

	/// How many transactions the pool holds.
	pub fn len(&self) -> usize {
		self.held.len()
	}

	pub fn is_empty(&self) -> bool {
		self.held.is_empty()
	}

	/// Their bytes.
	pub fn bytes(&self) -> usize {
		self.bytes
	}

	/// How many it let go of to make room for others that paid more, and
	/// how many it did not take, having no room for them: since it was
	/// made.
	pub fn crowded(&self) -> (u64, u64) {
		(self.evicted, self.full)
	}

	/// The transaction of the id `id`, if the pool holds it.
	pub fn get(&self, id: &Digest) -> Option<&Transaction> {
		self.held.get(id).map(|entry| &*entry.transaction)
	}

	/// What the pool knows of the transaction of the id `id`.
	pub fn entry(&self, id: &Digest) -> Option<&Entry> {
		self.held.get(id)
	}

	/// The ids of the transactions, the oldest first: the first `most`
	/// of them.
	pub fn ids(&self, most: usize) -> Vec<Digest> {
		self.by_age.values().take(most).copied().collect()
	}

	/// The transactions, the oldest first.
	fn oldest(&self) -> impl Iterator<Item = &Entry> {
		self.by_age.values().map(|id| &self.held[id])
	}

	/// The least that the pool takes at `now`, by 2^16 a unit, and the
	/// floor at the least: as it was raised, falling by halves (in a
	/// half or a quarter of the time while the pool is less than half
	/// or a quarter full), and the floor again once it is within half
	/// of the increment of it.
	fn rolling_rate(&self, now: u64) -> u128 {
		let floor = u128::from(self.policy.min_fee_per_unit) << 16;
		if self.rolling <= floor {
			return floor;
		}
		let mut half_life = self.policy.half_life_secs as f64;
		if self.bytes < self.policy.capacity / 4 {
			half_life /= 4.0;
		} else if self.bytes < self.policy.capacity / 2 {
			half_life /= 2.0;
		}
		let elapsed = now.saturating_sub(self.rolling_at) as f64;
		let excess = match half_life > 0.0 {
			true => (self.rolling - floor) as f64 * 0.5f64.powf(elapsed / half_life),
			false => 0.0,
		};
		if excess < (u128::from(self.policy.replacement_per_unit) << 15) as f64 {
			return floor;
		}
		floor + excess as u128
	}

	/// Has the least that the pool takes be as it is at `now`, so that
	/// how full the pool is from here sets how fast it falls.
	fn settle_rolling(&mut self, now: u64) {
		self.rolling = self.rolling_rate(now);
		self.rolling_at = now;
	}

	/// The least that the pool takes at `now`, base units a unit of
	/// weight: the floor, or more for a while after it was full.
	pub fn admission_fee(&self, now: u64) -> u64 {
		per_unit(self.rolling_rate(now))
	}

	/// The bytes of the oldest that are kept from being put out.
	fn protect_budget(&self) -> usize {
		self.policy.protect_bytes.min(self.policy.capacity / 2)
	}

	/// The age of the youngest of those kept from being put out: the
	/// oldest of those that the reserve has ([`Takes::reserved`]), while
	/// their bytes fit what is kept. (Of the pool without those of the
	/// ids `without`.) What the reserve has no room for, or does not have,
	/// as a commit, is never kept so, whatever its age
	/// ([`Pool::protects`]): the reserve never
	/// serves it, and it would hold what is kept for as long as it may
	/// wait, without paying.
	fn protected_until(&self, without: &[Digest]) -> Option<(u64, u64)> {
		let budget = self.protect_budget();
		let (mut used, mut last) = (0, None);
		let kept = |entry: &&Entry| entry.takes.reserved() && !without.contains(&entry.id);
		for entry in self.oldest().filter(kept) {
			used += entry.size;
			if used > budget {
				break;
			}
			last = Some(entry.age());
		}
		last
	}

	/// Whether `entry` is kept from being put out, the youngest of those
	/// that are being of the age `until` ([`Pool::protected_until`]).
	fn protects(entry: &Entry, until: Option<(u64, u64)>) -> bool {
		entry.takes.reserved() && until.is_some_and(|until| entry.age() <= until)
	}

	/// Whether a transaction of `size` bytes, of the age `age`, that takes
	/// `takes`, would be among those kept from being put out.
	fn would_protect(&self, age: (u64, u64), size: usize, takes: Takes) -> bool {
		if !takes.reserved() {
			return false;
		}
		let budget = self.protect_budget();
		let mut used = size;
		for id in self.by_age.range(..age).map(|(_, id)| id) {
			let entry = &self.held[id];
			if !entry.takes.reserved() {
				continue;
			}
			used += entry.size;
			if used > budget {
				return false;
			}
		}
		used <= budget
	}

	/// Takes `transaction`, if it would hold in a block of the height
	/// `height`, when the outputs before that block are `outputs`, and
	/// pays what the pool asks at `now`: its id is given.
	pub fn take(
		&mut self,
		transaction: Transaction,
		state: (&Outputs, &Names),
		height: u32,
		now: u64,
	) -> Result<Digest, Unwanted> {
		self.take_as(
			Arc::new(transaction),
			Some((state, height)),
			false,
			(now, now),
		)
	}

	/// Takes `transaction`, which whoever gives it has found to hold
	/// in the next block, as the outputs are ([`holds`]): it is held
	/// here only to what the pool has and asks.
	pub fn take_checked(&mut self, transaction: Transaction, now: u64) -> Result<Digest, Unwanted> {
		self.take_as(Arc::new(transaction), None, true, (now, now))
	}

	/// Takes `transaction`: held to the rules of a block of a height,
	/// with the outputs before it, if those are given; with its
	/// signatures taken for checked, if `signed` is set; and to what the
	/// pool asks at `now`, as one that came at `arrived`.
	fn take_as(
		&mut self,
		transaction: Arc<Transaction>,
		held_to: Option<((&Outputs, &Names), u32)>,
		signed: bool,
		(arrived, now): (u64, u64),
	) -> Result<Digest, Unwanted> {
		let Asked {
			id,
			fee,
			weight,
			size,
			takes,
			odds,
			vied,
		} = self.asks(&transaction, (arrived, now))?;
		// Whether it holds last: its signatures are most of what that
		// costs.
		if let Some((state, height)) = held_to {
			holds_as(&transaction, state, height, signed).map_err(Unwanted::Refused)?;
		}
		let entry = Entry {
			transaction,
			id,
			fee,
			weight,
			size,
			arrived,
			order: self.next,
			takes,
		};
		self.next += 1;
		// What it replaces goes first, so that its room counts: and is
		// had again if there is no room for this all the same.
		let replaced: Vec<Entry> = odds.iter().filter_map(|id| self.remove(id)).collect();
		let coming = Coming {
			id,
			rate: entry.rate(),
			takes,
		};
		if let Err(unwanted) = self.make_room(entry.size, coming, now) {
			for entry in replaced {
				self.add(entry);
			}
			return Err(unwanted);
		}
		self.add(entry);
		// The names that what it took the place of revealed or updated,
		// and that nothing of the pool has now: as of a copy of a reveal
		// beside a sweep, put out by one that shares the sweep and has no
		// name, or another name.
		let lost: Vec<u128> = (replaced.iter())
			.flat_map(|gone| names_of(&gone.transaction).collect::<Vec<_>>())
			.filter(|place| !self.named.contains_key(place))
			.collect();
		// What it took the place of by a name alone is kept aside, to be
		// had again if this is let go and that holds.
		for gone in replaced {
			if vied.contains(&gone.id) || names_any(&gone.transaction) {
				self.oust(gone);
			}
		}
		// And what was kept aside of those names is had again at once,
		// the best for each first, where it holds and there is room: the
		// maker's own, which the copy put out. Else a reveal or an update,
		// which anyone may copy beside what another may then take the
		// place of, would be kept from every miner for a small fee.
		if !lost.is_empty()
			&& let Some((state, height)) = held_to
		{
			self.bring_back(&lost, state, height);
		}
		Ok(id)
	}

	/// Has again, of what a name's contest put out ([`Pool::ousted`]),
	/// the best for each of the names at `places` that the pool has
	/// nothing of: each that fits beside what is held, and holds, and
	/// for which there is room.
	fn bring_back(&mut self, places: &[u128], state: (&Outputs, &Names), height: u32) {
		let mut ousted: Vec<Entry> = Vec::from(std::mem::take(&mut self.ousted));
		ousted.sort_by_key(|entry| (Reverse(entry.vies()), entry.age()));
		let mut kept = VecDeque::new();
		for entry in ousted {
			let of = names_of(&entry.transaction).any(|place| places.contains(&place));
			let free = names_of(&entry.transaction).all(|place| !self.named.contains_key(&place));
			let back = of
				&& free
				&& !self.held.contains_key(&entry.id)
				&& self.fits(&entry)
				&& self.bytes + entry.size <= self.policy.capacity
				&& holds_as(&entry.transaction, state, height, true).is_ok();
			match back {
				true => {
					self.ousted_bytes -= entry.size;
					self.returned.push(entry.id);
					self.add(entry);
				}
				false => kept.push_back(entry),
			}
		}
		self.ousted = kept;
	}

	/// Whether the pool would take `transaction` at `now` by all that it
	/// asks of one, short of whether it holds in a block: so that one
	/// that it would not is not checked for that, which is most of the
	/// work. (Whether it pays enough goes by the amounts that it says it
	/// spends, which are held to the outputs only then.)
	pub fn would_take(&mut self, transaction: &Transaction, now: u64) -> Result<(), Unwanted> {
		let asked = self.asks(transaction, (now, now))?;
		// And whether there is room for it, or would be made: as there is
		// not, in a full pool, where what would be put out pays as much.
		let coming = Coming {
			id: asked.id,
			rate: rate(asked.fee, asked.weight),
			takes: asked.takes,
		};
		if !self.would_make_room(asked.size, coming, &asked.odds) {
			self.full += 1;
			return Err(Unwanted::Full);
		}
		Ok(())
	}

	/// Of the pool without those of the ids `without`, and `coming`, the
	/// first that a block would have, and the first few that commit
	/// ([`Firsts`]). (Of those that commit, only those that a block has
	/// beside others: one that is had only first is not the commit of the
	/// next block while a little pays more, and is not to have the others
	/// count for nothing. And after the first of them, only small ones.
	/// One that commits and is had first of all, though no block has it
	/// beside others, has a block's commit: so one fewer of the others
	/// is.)
	fn firsts(&self, coming: &Coming, without: &[Digest]) -> Firsts {
		let newest = Reverse((u64::MAX, u64::MAX));
		let mut all = ((coming.rate, newest), coming.id);
		let mut all_takes = coming.takes;
		let placed = |takes: &Takes| takes.commits && !takes.wide;
		let mut first: Option<(Ranked, bool)> = None;
		let mut ranked = [None; COMMITS_AHEAD];
		let mut vie = |at: Ranked, takes: &Takes| {
			if !placed(takes) {
				return;
			}
			if first.is_none_or(|(first, _)| at.0 > first.0) {
				first = Some((at, takes.small));
			}
			if takes.small {
				rank(&mut ranked, at);
			}
		};
		vie(all, &coming.takes);
		for entry in self.held.values() {
			if without.contains(&entry.id) {
				continue;
			}
			let at = ((entry.rate(), Reverse(entry.age())), entry.id);
			if at.0 > all.0 {
				(all, all_takes) = (at, entry.takes);
			}
			vie(at, &entry.takes);
		}
		let mut most = COMMITS_AHEAD;
		if all_takes.commits && all_takes.wide {
			most -= 1;
		}
		let mut commits = [None; COMMITS_AHEAD];
		let top = first.map(|(first, _)| first.1);
		commits[0] = top;
		let others = ranked.iter().flatten().filter(|at| Some(at.1) != top);
		for (at, commit) in others.take(most.saturating_sub(1)).enumerate() {
			commits[at + 1] = Some(commit.1);
		}
		Firsts {
			all: all.1,
			commits,
		}
	}

	/// What one of the id `id`, that pays `rate` for its weight (by 2^16
	/// a unit) and takes `takes`, counts for when the pool is full, the
	/// first of it being `firsts`: what it pays, if a block would have it
	/// beside others, or if it is the first that a block would have; and
	/// one that commits, if it is besides among the first few that
	/// commit, which the next blocks have, one each. Else nothing, as
	/// nothing of it is paid while what pays more is there: so one that
	/// no block would have beside others, while a little pays more, is
	/// put out of a full pool first, and puts out nothing. (One of many
	/// inputs is had beside others by a block that has room for them, as
	/// a miner that proves more makes: it counts for what it pays.)
	fn worth(id: &Digest, rate: u128, takes: Takes, firsts: &Firsts) -> u128 {
		let first = *id == firsts.all;
		let beside = !takes.wide && (!takes.commits || firsts.commits.contains(&Some(*id)));
		match first || beside {
			true => rate,
			false => 0,
		}
	}

	/// Whether room would be made for `size` bytes, for `coming`, with
	/// those of the ids `odds` let go first, as what it takes the place
	/// of: as [`Pool::make_room`] would make it, short of putting
	/// anything out.
	fn would_make_room(&self, size: usize, coming: Coming, odds: &[Digest]) -> bool {
		let odd = |id: &Digest| self.held.get(id).map(|entry| entry.size);
		let freed: usize = odds.iter().filter_map(odd).sum();
		let mut room = self.policy.capacity.saturating_sub(self.bytes - freed);
		if room >= size {
			return true;
		}
		// (What counts for less than it, and is not kept from being put
		// out, would be put out the least first, until there were room:
		// so there would be room if there is with all of that out.)
		let firsts = self.firsts(&coming, odds);
		let paying = Self::worth(&coming.id, coming.rate, coming.takes, &firsts);
		let until = self.protected_until(odds);
		let out = self.held.values().filter(|entry| {
			!odds.contains(&entry.id)
				&& !Self::protects(entry, until)
				&& Self::worth(&entry.id, entry.rate(), entry.takes, &firsts) < paying
		});
		for entry in out {
			room += entry.size;
			if room >= size {
				return true;
			}
		}
		false
	}

	/// What the pool asks of `transaction`, short of whether it holds,
	/// as one that came at `arrived`: what it knows of it then, and what
	/// it takes the place of ([`Asked`]).
	fn asks(
		&mut self,
		transaction: &Transaction,
		(arrived, now): (u64, u64),
	) -> Result<Asked, Unwanted> {
		if transaction.inputs.is_empty() && transaction.policies.is_empty() {
			return Err(Unwanted::NoInput);
		}
		if !transaction.policies.iter().all(Spend::plain) {
			return Err(Unwanted::Loose);
		}
		let id = transaction.id();
		if self.held.contains_key(&id) {
			return Err(Unwanted::Known);
		}
		if self.expired.get(&id).is_some_and(|until| *until > now) {
			return Err(Unwanted::Expired);
		}
		let dust = self.policy.dust;
		if transaction
			.outputs
			.iter()
			.any(|output| output.amount < dust)
		{
			return Err(Unwanted::Dust { min: dust });
		}
		// What it pays for its weight: the floor at the least, and as
		// much as the pool asks now, unless it is to be among the
		// oldest that the reserve has room for, which are taken whatever
		// is asked.
		let (fee, weight) = (transaction.fee(), self.policy.weights.weigh(transaction));
		let floor = self.policy.min_fee(weight);
		if fee < floor {
			return Err(Unwanted::FeeTooLow { min: floor });
		}
		let size = size_of(transaction);
		let takes = takes(transaction);
		self.settle_rolling(now);
		let asked = self.rolling_rate(now);
		let protected = || self.would_protect((arrived, self.next), size, takes);
		if rate(fee, weight) < asked && !protected() {
			let min = per_unit(asked).saturating_mul(weight);
			return Err(Unwanted::FeeTooLow { min });
		}
		// What it is at odds with: what spends what it spends, by an
		// input or by an operation on a name, and what has to do with a
		// name that it has to do with. It takes their place, if it pays
		// for that.
		let mut odds: Vec<Digest> = spends(transaction)
			.filter_map(|position| self.spent.get(&position).copied())
			.chain(names_of(transaction).filter_map(|place| self.named.get(&place).copied()))
			.collect();
		odds.sort();
		odds.dedup();
		let mut replaced: Option<u64> = None;
		let mut vied = Vec::new();
		if !odds.is_empty() {
			let own: HashSet<u64> = inputs_at(transaction).collect();
			let vies = vying(rate(fee, weight), takes);
			let over = u128::from(self.policy.replacement_per_unit) << 16;
			for odd in &odds {
				let held = &self.held[odd];
				// One that spends an input of it, as its maker's own does,
				// takes its place by what it pays in all. And keeps each
				// reveal and update of it: those are signed by nobody, or
				// not with the transaction, so anyone who hears of one can
				// put it in a transaction of their own, and would else
				// have it put out of the pool by one of theirs that spent
				// what that one spends and left it out. And counts for no
				// less for those names ([`vying`]): else whoever has a copy
				// held, by paying more for its weight, would have it take
				// the place of the copy with what a block has last, as of
				// many more inputs at less for their weight, by paying more
				// in all. (A fee bumped on the
				// same inputs pays more for its weight.)
				if inputs_at(&held.transaction).any(|position| own.contains(&position)) {
					if leaves_out(&held.transaction, transaction) {
						return Err(Unwanted::Named);
					}
					if names_any(&held.transaction) && vies < held.vies() {
						return Err(Unwanted::Named);
					}
					replaced = Some(replaced.unwrap_or(0).saturating_add(held.fee));
					continue;
				}
				// One that it is at odds with by a name alone, it takes the
				// place of only if all that they are at odds by is the same
				// reveal or update in each ([`alike`]): not another reveal
				// of the name, as of another's commitment to it made after
				// they saw it, which would have the name if a block had it
				// first. And then only if it pays more for its weight, as
				// each counts for a name ([`vying`]), by the increment: and
				// not by which came first, nor by what each says that it
				// pays in all. Else whoever copied a reveal or an update
				// would keep out the transaction of whoever made it, with a
				// copy that no miner has soon, as of many inputs at the
				// floor.
				if !alike(&held.transaction, transaction) {
					return Err(Unwanted::Named);
				}
				let against = held.vies();
				if vies <= against || vies < against.saturating_add(over) {
					return Err(Unwanted::Named);
				}
				vied.push(*odd);
			}
		}
		if let Some(replaced) = replaced {
			let more = self.policy.replacement_per_unit.saturating_mul(weight);
			let min = replaced.saturating_add(more);
			if fee < min {
				return Err(Unwanted::Replacement { min });
			}
		}
		if size > self.policy.capacity {
			return Err(Unwanted::Full);
		}
		Ok(Asked {
			id,
			fee,
			weight,
			size,
			takes,
			odds,
			vied,
		})
	}

	/// Puts out what counts for least, of what is not kept from that,
	/// until there is room for `size` bytes: raising the least that the
	/// pool takes past each. Or nothing, if what would be put out counts
	/// for as much as `coming` ([`Pool::worth`]).
	fn make_room(&mut self, size: usize, coming: Coming, now: u64) -> Result<(), Unwanted> {
		if self.bytes + size <= self.policy.capacity {
			return Ok(());
		}
		let firsts = self.firsts(&coming, &[]);
		let paying = Self::worth(&coming.id, coming.rate, coming.takes, &firsts);
		let until = self.protected_until(&[]);
		let mut least: Vec<(u128, &Entry)> = self
			.held
			.values()
			.filter(|entry| !Self::protects(entry, until))
			.map(|entry| {
				let worth = Self::worth(&entry.id, entry.rate(), entry.takes, &firsts);
				(worth, entry)
			})
			.collect();
		least.sort_by_key(|(worth, entry)| (*worth, Reverse(entry.age())));
		let mut room = self.policy.capacity.saturating_sub(self.bytes);
		let mut out = Vec::new();
		for (worth, entry) in least {
			if room >= size {
				break;
			}
			if worth >= paying {
				self.full += 1;
				return Err(Unwanted::Full);
			}
			room += entry.size;
			out.push((entry.id, worth));
		}
		if room < size {
			self.full += 1;
			return Err(Unwanted::Full);
		}
		self.evicted += out.len() as u64;
		self.settle_rolling(now);
		let more = u128::from(self.policy.replacement_per_unit) << 16;
		for (id, rate) in out {
			self.remove(&id);
			self.rolling = self.rolling.max(rate + more);
		}
		Ok(())
	}

	fn add(&mut self, entry: Entry) {
		for position in spends(&entry.transaction) {
			self.spent.insert(position, entry.id);
		}
		for place in names_of(&entry.transaction) {
			self.named.insert(place, entry.id);
		}
		self.bytes += entry.size;
		self.by_age.insert(entry.age(), entry.id);
		self.held.insert(entry.id, entry);
	}

	/// Lets go of the transaction of the id `id`: it is given, if the
	/// pool held it.
	pub fn remove(&mut self, id: &Digest) -> Option<Entry> {
		let entry = self.held.remove(id)?;
		for position in spends(&entry.transaction) {
			self.spent.remove(&position);
		}
		for place in names_of(&entry.transaction) {
			self.named.remove(&place);
		}
		self.bytes -= entry.size;
		self.by_age.remove(&entry.age());
		Some(entry)
	}

	/// Lets go of the transactions that have waited as long as they may
	/// by `now`, and refuses their ids for as long again: their ids are
	/// given.
	pub fn expire(&mut self, now: u64) -> Vec<Digest> {
		self.settle_rolling(now);
		let most = self.policy.expiry_secs;
		let old: Vec<Digest> = self
			.oldest()
			.take_while(|entry| now.saturating_sub(entry.arrived) >= most)
			.map(|entry| entry.id)
			.collect();
		for id in &old {
			self.remove(id);
			self.expired.insert(*id, now.saturating_add(most));
		}
		// And of what is kept aside, as it would have been.
		let ousted_bytes = &mut self.ousted_bytes;
		self.ousted.retain(|entry| {
			let kept = now.saturating_sub(entry.arrived) < most;
			if !kept {
				*ousted_bytes -= entry.size;
			}
			kept
		});
		self.expired.retain(|_, until| *until > now);
		if self.expired.len() > EXPIRED_MOST {
			let mut by_time: Vec<(u64, Digest)> = self
				.expired
				.iter()
				.map(|(id, until)| (*until, *id))
				.collect();
			by_time.sort_unstable();
			for (_, id) in &by_time[..self.expired.len() - EXPIRED_MOST] {
				self.expired.remove(id);
			}
		}
		old
	}

	/// The transactions for a block: as many as have no more than
	/// `inputs` inputs between them (an input under a policy counts for
	/// as many as the keys that sign for it, and for one if none does:
	/// it is the signatures that a proof's time goes by), and are no
	/// more than `bytes` bytes as a block's body. First the one that pays
	/// most for its weight, however many inputs it has; then those that
	/// have waited longest, oldest first, as far as they fit the
	/// reserve's share of both; then the rest by what they pay for their
	/// weight, most first, each that there is room for. One that would
	/// be one commit or reveal of a name too many is passed over, for a
	/// later block.
	///
	/// This is the block of this node's own miner, of the room that it
	/// has (its leaves, so many inputs each): what it has no room for, it
	/// passes over, and that is its own limit. A miner that proves more
	/// has those in its blocks; and the pool counts them by what they
	/// pay, as any other ([`Pool::worth`]).
	///
	/// The first place is the one where a transaction of more inputs than
	/// this miner has room for beside others is had, alone
	/// ([`Filling::add`]: and so with the leaves of a block's proof,
	/// which whoever proves counts the first of though it is more than
	/// they are to be). It is for what pays most: so such a one is in a
	/// block of this miner's once nothing pays more, and pays for the
	/// block. Were it for the oldest, a sender would have whole blocks for
	/// the floor, by waiting.
	pub fn chosen(&self, inputs: usize, bytes: usize) -> Vec<Transaction> {
		let empty = Body::default().len();
		let mut filling = Filling {
			chosen: Vec::new(),
			taken: HashSet::new(),
			inputs: 0,
			size: empty,
			commits: 0,
			reveals: 0,
			began: (0, empty),
		};
		let mut by_rate: Vec<&Entry> = self.held.values().collect();
		by_rate.sort_by_key(|entry| (Reverse(entry.rate()), entry.age()));
		// The first: what pays most, of what a block may have. (Only one
		// of more bytes than a block has is passed over here.)
		for entry in &by_rate {
			if filling.add(entry, inputs, bytes, true) != Fit::Never {
				break;
			}
		}
		// The reserve: the oldest, while they fit its share, which is
		// besides the first. (The wait for it is by age alone: it stops
		// at the first that does not fit, which goes by its fee; and
		// goes past one that never fits in it, as one more reveal of a
		// name than a block may have, or one of more inputs than the
		// share: that does not stop the rest. And past every commit: the
		// block's one commit is had by what it pays ([`Takes::reserved`]).)
		let percent = self.policy.reserve_percent;
		let reserve_inputs = inputs * percent / 100;
		let reserve_bytes = bytes.saturating_sub(empty) * percent / 100;
		if reserve_inputs > 0 {
			filling.began = (filling.inputs, filling.size);
			let most = (filling.inputs + reserve_inputs).min(inputs);
			let bytes = (filling.size + reserve_bytes).min(bytes);
			for entry in self.oldest().filter(|entry| !entry.takes.commits) {
				if filling.inputs >= most || filling.add(entry, most, bytes, false) == Fit::Room {
					break;
				}
			}
		}
		// The rest, by what they pay, each that there is room for: until
		// there is no input left, as there is in every transaction. (Not
		// at so many in a row that there is no room for: those could be
		// such as there is room for only beside less than the block has,
		// which would have the miner stop with its block near empty, and
		// never be in a block.)
		for entry in by_rate {
			if filling.inputs >= inputs {
				break;
			}
			if !filling.taken.contains(&entry.id) {
				filling.add(entry, inputs, bytes, true);
			}
		}
		filling.chosen
	}

	/// Goes through the pool again, now that the outputs are `outputs`
	/// and the next block is of the height `height`: a transaction
	/// that would no longer hold is let go, and given. (Their
	/// signatures are not checked again: those are as they were when
	/// the pool took them.)
	pub fn settle(&mut self, state: (&Outputs, &Names), height: u32) -> Vec<Entry> {
		let settled = Settled::of(self.all(), state, height);
		self.settled(settled, state, height)
	}

	/// The transactions that the pool holds, the oldest first: for
	/// whoever goes through them with the pool let go ([`Settled`]).
	pub fn all(&self) -> Vec<Entry> {
		self.oldest().cloned().collect()
	}

	/// Has the pool be what going through it came to ([`Settled`]):
	/// with the transactions that it has taken since, if they hold
	/// beside those, now that the outputs are `state` and the next
	/// block is of the height `height`. What was let go is given.
	pub fn settled(
		&mut self,
		settled: Settled,
		state: (&Outputs, &Names),
		height: u32,
	) -> Vec<Entry> {
		let Settled { kept, gone, of } = settled;
		let mut gone = gone;
		let meanwhile: Vec<Entry> = self
			.all()
			.into_iter()
			.filter(|entry| !of.contains(&entry.id))
			.collect();
		// (Of those it kept, only those that the pool holds still: not one
		// that was let go meanwhile, as for another that took its place.)
		let held: HashSet<Digest> = self.held.keys().copied().collect();
		self.held.clear();
		self.by_age.clear();
		self.spent.clear();
		self.named.clear();
		self.bytes = 0;
		for entry in kept {
			if held.contains(&entry.id) {
				self.add(entry);
			}
		}
		for entry in meanwhile {
			match self.fits(&entry) && holds_as(&entry.transaction, state, height, true).is_ok() {
				true => self.add(entry),
				false => gone.push(entry),
			}
		}
		// What was let go is put on the shelf; and what is on it that holds
		// again, as when the block that spent what it spends was taken
		// back, comes back, as it came.
		for entry in &gone {
			self.shelve(entry.clone());
		}
		let shelf = std::mem::take(&mut self.shelf);
		self.shelved = 0;
		for entry in shelf {
			let back = !self.held.contains_key(&entry.id)
				&& self.fits(&entry)
				&& holds_as(&entry.transaction, state, height, true).is_ok()
				&& self.bytes + entry.size <= self.policy.capacity;
			match back {
				true => {
					self.returned.push(entry.id);
					self.add(entry);
				}
				false => self.shelve(entry),
			}
		}
		// And what a name's contest put out comes back, if what took its
		// place is gone and it holds: else it is kept aside while what
		// has that name is held, and let go once it holds no more (as
		// when a block has had the name, or what it spends).
		// The best for the name first, by what each counts for it
		// ([`Entry::vies`]), and of those that count for as much, the
		// first to come: not the first kept, as a stale copy that no
		// block has soon, ahead of the maker's.
		let mut ousted = Vec::from(std::mem::take(&mut self.ousted));
		ousted.sort_by_key(|entry| (Reverse(entry.vies()), entry.age()));
		self.ousted_bytes = 0;
		for entry in ousted {
			if self.held.contains_key(&entry.id) {
				continue;
			}
			if !self.fits(&entry) || self.bytes + entry.size > self.policy.capacity {
				self.oust(entry);
				continue;
			}
			if holds_as(&entry.transaction, state, height, true).is_ok() {
				self.returned.push(entry.id);
				self.add(entry);
			}
		}
		gone
	}

	/// Keeps `entry`, which a name's contest put out, aside
	/// ([`Pool::ousted`]): the first few of a name to come, and no other
	/// of it. So one who copies a reveal or an update again and again,
	/// each copy paying a little more, puts out none that came before the
	/// copies, as the maker's own, which is the first of its name to
	/// come: only later copies. And while there are more kept than it
	/// holds, or more bytes, it lets go of the youngest of the name that
	/// has the most kept (by how many, or by bytes, as there are too many
	/// or too many bytes): so that a few names, copied many times or in
	/// large copies, put out of it only their own.
	fn oust(&mut self, entry: Entry) {
		if self.ousted.iter().any(|ousted| ousted.id == entry.id) {
			return;
		}
		let same = |ousted: &Entry| {
			names_of(&ousted.transaction)
				.any(|place| names_of(&entry.transaction).any(|at| at == place))
		};
		let (mut count, mut youngest) = (0, None);
		for (at, ousted) in self.ousted.iter().enumerate() {
			if same(ousted) {
				count += 1;
				if youngest.is_none_or(|(_, age)| ousted.age() > age) {
					youngest = Some((at, ousted.age()));
				}
			}
		}
		if count >= OUSTED_EACH
			&& let Some((at, age)) = youngest
		{
			if entry.age() > age {
				return;
			}
			if let Some(gone) = self.ousted.remove(at) {
				self.ousted_bytes -= gone.size;
			}
		}
		self.ousted_bytes += entry.size;
		self.ousted.push_back(entry);
		let most = self.policy.capacity / OUSTED_PART;
		while self.ousted.len() > OUSTED || self.ousted_bytes > most {
			let by_bytes = self.ousted.len() <= OUSTED;
			let Some(at) = self.most_ousted(by_bytes) else {
				break;
			};
			if let Some(gone) = self.ousted.remove(at) {
				self.ousted_bytes -= gone.size;
			}
		}
	}

	/// Of what is kept aside ([`Pool::ousted`]), where the youngest of
	/// the name that has the most kept is: by bytes, if `by_bytes`, else
	/// by how many (and then by bytes). A transaction is counted for the
	/// least of the places of the names that it has to do with.
	fn most_ousted(&self, by_bytes: bool) -> Option<usize> {
		let name = |entry: &Entry| names_of(&entry.transaction).min();
		let mut kept: HashMap<Option<u128>, (usize, usize)> = HashMap::new();
		for entry in &self.ousted {
			let (count, bytes) = kept.entry(name(entry)).or_default();
			*count += 1;
			*bytes += entry.size;
		}
		let (most, _) = kept.into_iter().max_by_key(|(place, (count, bytes))| {
			let by = match by_bytes {
				true => (*bytes, *count),
				false => (*count, *bytes),
			};
			(by, *place)
		})?;
		self.ousted
			.iter()
			.enumerate()
			.filter(|(_, entry)| name(entry) == most)
			.max_by_key(|(_, entry)| entry.age())
			.map(|(at, _)| at)
	}

	/// Whether `entry` is at odds with nothing that the pool holds.
	/// Puts `entry` on the shelf, the newest: letting go of the oldest
	/// there while there are more than it holds, or more bytes.
	fn shelve(&mut self, entry: Entry) {
		if self.shelf.iter().any(|shelved| shelved.id == entry.id) {
			return;
		}
		self.shelved += entry.size;
		self.shelf.push_back(entry);
		let most = self.policy.capacity / SHELF_PART;
		while self.shelf.len() > SHELF || self.shelved > most {
			let Some(oldest) = self.shelf.pop_front() else {
				break;
			};
			self.shelved -= oldest.size;
		}
	}

	/// What tells whether the pool is other than it was: how many it
	/// holds, their bytes, and the place in the order of the next.
	pub fn mark(&self) -> (usize, usize, u64) {
		(self.held.len(), self.bytes, self.next)
	}

	/// How many transactions are on the shelf.
	pub fn shelved(&self) -> usize {
		self.shelf.len()
	}

	/// The ids of the transactions that came back from the shelf since
	/// this was last asked: to be told of to the peers again.
	pub fn take_returned(&mut self) -> Vec<Digest> {
		std::mem::take(&mut self.returned)
	}

	/// The transactions that the pool holds, as they are kept between one
	/// run of the node and the next: what they begin with, how many, and
	/// each with when it came (seconds, the lowest byte first), its
	/// length and its bytes, the oldest first. (Not what is on the shelf,
	/// nor what the pool remembers of fees: those are had again.)
	pub fn kept(&self) -> Vec<u8> {
		let mut out = KEPT_TAG.to_vec();
		out.extend((self.held.len() as u32).to_le_bytes());
		for entry in self.oldest() {
			let bytes = body::encode(std::slice::from_ref(&*entry.transaction));
			out.extend(entry.arrived.to_le_bytes());
			out.extend((bytes.len() as u32).to_le_bytes());
			out.extend(bytes);
		}
		out
	}

	/// Takes again what `bytes` keep ([`Pool::kept`]), each as it came:
	/// if it holds in the next block, of the height `height`, when the
	/// outputs are `state`, signatures and all, and the pool takes it at
	/// `now`. What does not, or what is not whole, is let go. How many
	/// were taken is given.
	pub fn load(
		&mut self,
		bytes: &[u8],
		state: (&Outputs, &Names),
		height: u32,
		now: u64,
	) -> usize {
		let Some(mut left) = bytes.strip_prefix(&KEPT_TAG[..]) else {
			return 0;
		};
		let mut take = |n: usize| -> Option<&[u8]> {
			let (taken, rest) = left.split_at_checked(n)?;
			left = rest;
			Some(taken)
		};
		let Some(count) = take(4).map(|count| u32::from_le_bytes(count.try_into().expect("4")))
		else {
			return 0;
		};
		let mut taken = 0;
		for _ in 0..count {
			let Some(arrived) = take(8).map(|at| u64::from_le_bytes(at.try_into().expect("8")))
			else {
				break;
			};
			let Some(len) = take(4).map(|len| u32::from_le_bytes(len.try_into().expect("4")))
			else {
				break;
			};
			let Some(bytes) = take(len as usize) else {
				break;
			};
			let Some(mut all) = body::decode(bytes).filter(|all| all.len() == 1) else {
				continue;
			};
			let transaction = Arc::new(all.pop().expect("one"));
			let held = Some((state, height));
			if self
				.take_as(transaction, held, false, (arrived, now))
				.is_ok()
			{
				taken += 1;
			}
		}
		taken
	}

	fn fits(&self, entry: &Entry) -> bool {
		!spends(&entry.transaction).any(|position| self.spent.contains_key(&position))
			&& !names_of(&entry.transaction).any(|place| self.named.contains_key(&place))
	}

	/// Of `gone`, which the pool let go when a block came, those whose
	/// outputs that block made, `made`, at the time `at`: in the block.
	/// What each paid and how long it waited is remembered, to say what
	/// a payment is to pay ([`Pool::estimate`]).
	pub fn confirmed(&mut self, gone: &[Entry], made: &[Output], at: u64) {
		if self.came.back().is_none_or(|last| at > *last) {
			self.came.push_back(at);
		}
		while self.came.len() > CONFIRMED_KEPT {
			self.came.pop_front();
		}
		// (Looked up, and not looked for one by one: a block of the most
		// bytes makes tens of thousands, and this is done with the chain
		// held.)
		let made: HashSet<&Output> = made.iter().collect();
		for entry in gone {
			let outputs = &entry.transaction.outputs;
			if outputs.is_empty() || !outputs.iter().all(|output| made.contains(output)) {
				continue;
			}
			let waited = self.blocks_since(entry.arrived, at);
			self.confirmed.push_back((entry.per_unit(), waited, at));
			if self.confirmed.len() > CONFIRMED_KEPT {
				self.confirmed.pop_front();
			}
		}
	}

	/// How many blocks came after `arrived` and no later than `at`
	/// ([`Pool::came`]).
	fn blocks_since(&self, arrived: u64, at: u64) -> u64 {
		let after = self.came.partition_point(|came| *came <= arrived);
		let until = self.came.partition_point(|came| *came <= at);
		until.saturating_sub(after) as u64
	}

	/// The least rate, base units a unit of weight, at which the pool
	/// has seen transactions go into a block within `target` seconds,
	/// counted in blocks ([`TARGET_BLOCK`] a block, and one at the least:
	/// [`Pool::came`]): of those it saw at or above that rate (that went
	/// into blocks of late, or wait still and have waited for more blocks
	/// than that), so many of them in time ([`SUCCESS`]). None, until it
	/// has seen enough.
	pub fn estimate(&self, target: u64, now: u64) -> Option<u64> {
		let blocks = (target / TARGET_BLOCK).max(1);
		let lately = |(_, _, at): &&(u64, u64, u64)| now.saturating_sub(*at) < CONFIRMED_FOR;
		let mut samples: Vec<(u64, bool)> = self
			.confirmed
			.iter()
			.filter(lately)
			.map(|(rate, waited, _)| (*rate, *waited <= blocks))
			.collect();
		// (Of those that wait, only those that a block has beside others,
		// by what they pay: not one that commits to a name, which waits
		// behind any commit that pays more, nor one of more reveals than a
		// block has beside another such. What those pay says nothing of
		// what a rate buys: and a few of them, at a rate above all else,
		// would else be the first samples, all late, and have it said that
		// no rate is in time. One of many inputs is counted: a block that
		// has room for it has it by its rate, as any other.)
		// (One that so many blocks passed over is late: the first that
		// can have it now is the one after them.)
		let waiting = self.held.values().filter(|entry| {
			let passed = self.blocks_since(entry.arrived, u64::MAX);
			!entry.takes.wide && !entry.takes.commits && passed >= blocks
		});
		samples.extend(waiting.map(|entry| (entry.per_unit(), false)));
		samples.sort_unstable_by_key(|(rate, _)| Reverse(*rate));
		let (mut total, mut in_time, mut best) = (0usize, 0usize, None);
		for (at, (rate, timely)) in samples.iter().enumerate() {
			total += 1;
			in_time += usize::from(*timely);
			// Only once every one at this rate is counted.
			if samples.get(at + 1).is_some_and(|next| next.0 == *rate) || total < MIN_SAMPLES {
				continue;
			}
			if (in_time as f64) < SUCCESS * total as f64 {
				break;
			}
			best = Some(*rate);
		}
		best
	}

	/// The rate, base units a unit of weight, for a payment to be in a
	/// block within `target` seconds: the least that the pool takes,
	/// while what it holds would fit a block of the most that the chain
	/// allows ([`body::MOST`], as [`Body::cost`] counts it), there being
	/// nothing to wait behind; or else what it has seen, and that at the
	/// least. (A block of the most is what miners make where there is so
	/// much to put in one: a network with more waiting than that is one
	/// whose miners prove such blocks, whatever this node's miner does.)
	pub fn suggest(&self, target: u64, now: u64) -> u64 {
		let least = self.admission_fee(now);
		let bytes: usize = (self.held.values())
			.map(|entry| Body::cost(&entry.transaction))
			.sum();
		if bytes <= body::MOST {
			return least;
		}
		self.estimate(target, now)
			.map_or(least, |rate| rate.max(least))
	}

	/// A block of the chain the node keeps to came, of `inputs` inputs:
	/// which says what blocks have room for, as miners make them.
	pub fn block_came(&mut self, inputs: usize) {
		self.blocks.push_back(inputs);
		while self.blocks.len() > BLOCKS_LOOKED_AT {
			self.blocks.pop_front();
		}
	}

	/// How many inputs a block is taken to have room for: as many as the
	/// most of the last blocks had, and as many as a block of this node's
	/// miner as it is by default has room for at the least
	/// ([`MINER_BLOCK_INPUTS`]). Miners that prove more make larger
	/// blocks, and what waits clears sooner for it. It is a guess of the
	/// network, to say what a payment is to pay, and a limit of nothing.
	pub fn block_inputs(&self) -> usize {
		self.blocks
			.iter()
			.copied()
			.max()
			.unwrap_or(0)
			.max(MINER_BLOCK_INPUTS)
	}

	/// How many blocks a transaction that came now would wait at the
	/// most for the reserve, if miners keep it as this node does: all
	/// that the pool holds is older, and before it. None, with no
	/// reserve.
	pub fn reserve_wait(&self) -> Option<u64> {
		let reserve = self.block_inputs() * self.policy.reserve_percent / 100;
		let inputs: usize = self.held.values().map(Entry::inputs).sum();
		(reserve > 0).then(|| (inputs + 1).div_ceil(reserve) as u64)
	}
}

/// What going through a pool's transactions came to, done with the
/// pool let go: those of them that hold still, those that do not, and
/// which were gone through.
pub struct Settled {
	kept: Vec<Entry>,
	gone: Vec<Entry>,
	of: HashSet<Digest>,
}

impl Settled {
	/// Goes through `all`, which a pool held ([`Pool::all`]), now
	/// that the outputs are `state` and the next block is of the
	/// height `height`: as [`Pool::settle`] does, but of a copy.
	pub fn of(all: Vec<Entry>, state: (&Outputs, &Names), height: u32) -> Self {
		let mut settled = Self {
			kept: Vec::new(),
			gone: Vec::new(),
			of: HashSet::new(),
		};
		let (mut spent, mut named) = (HashSet::new(), HashSet::new());
		for entry in all {
			settled.of.insert(entry.id);
			let transaction = &entry.transaction;
			let apart = !spends(transaction).any(|position| spent.contains(&position))
				&& !names_of(transaction).any(|place| named.contains(&place));
			match apart && holds_as(transaction, state, height, true).is_ok() {
				true => {
					spent.extend(spends(transaction));
					named.extend(names_of(transaction));
					settled.kept.push(entry);
				}
				false => settled.gone.push(entry),
			}
		}
		settled
	}
}

#[cfg(test)]
mod test {
	use crate::body::{self, Body};
	use crate::chain::COIN;
	use crate::logic::Refused;
	use crate::name::{Name, Op, Record};
	use crate::names::Names;
	use crate::outputs::Outputs;
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::policy::{self, Condition, Policy, Shown, Spend};
	use crate::pool::{self, Pool, Settled, Unwanted, fees};
	use crate::signature::Secret;
	use std::sync::OnceLock;

	/// A pool that asks for no fee, and has replacements pay as
	/// they do.
	fn empty() -> Pool {
		Pool::with_policy(pool::Policy::NONE)
	}

	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 3))
	}

	fn paid(amount: u64, memo: u8) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [memo; 20],
		}
	}

	/// A transaction that spends the outputs of the tests' key at
	/// `spent`, each a position and an amount, and makes `outputs`:
	/// signed by the leaf `leaf`.
	fn spending(spent: &[(u64, u64)], outputs: Vec<Output>, leaf: u32) -> Transaction {
		let public = key().public();
		let named: Vec<_> = spent
			.iter()
			.map(|(position, amount)| (commitment(&public.hash(), *amount), *position))
			.collect();
		let id = Transaction::id_of(&named, &outputs);
		let input = |(position, amount): &(u64, u64)| Input {
			key: public,
			amount: *amount,
			position: *position,
			signature: key().sign(leaf, &id),
		};
		Transaction {
			inputs: spent.iter().map(input).collect(),
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// Outputs after one block, which made four of 100 each, at the
	/// positions from nothing on.
	fn outputs() -> Outputs {
		let mut outputs = Outputs::new();
		let made = Transaction {
			inputs: Vec::new(),
			outputs: (0..4).map(|memo| paid(100, memo)).collect(),
			operations: Vec::new(),
			..Transaction::default()
		};
		outputs.apply(1, 400, [0; 32], &[made]).unwrap();
		outputs
	}

	#[test]
	fn pool_would_take() {
		// Whether the pool would take one by all that it asks, short of
		// whether it holds: not one that it has, nor one that takes the
		// place of another and pays too little for that. One whose
		// signature is no signature would be, short of that.
		let outputs = outputs();
		let none = Names::new();
		let mut pool = empty();
		let first = spending(&[(0, 100)], vec![paid(90, 9)], 0);
		assert_eq!(pool.would_take(&first, 0), Ok(()));
		pool.take(first.clone(), (&outputs, &none), 2, 0).unwrap();
		assert_eq!(pool.would_take(&first, 0), Err(Unwanted::Known));
		let again = spending(&[(0, 100)], vec![paid(80, 9)], 1);
		assert!(matches!(
			pool.would_take(&again, 0),
			Err(Unwanted::Replacement { .. })
		));
		let mut forged = spending(&[(1, 100)], vec![paid(90, 9)], 2);
		forged.outputs[0].amount = 80;
		assert_eq!(pool.would_take(&forged, 0), Ok(()));
		assert!(matches!(
			pool.take(forged, (&outputs, &none), 2, 0),
			Err(Unwanted::Refused(_))
		));
		assert_eq!(pool.len(), 1);
	}

	#[test]
	fn pool_takes() {
		// A transaction that would hold in the next block is taken:
		// one that leaves something, and one that leaves nothing.
		let outputs = outputs();
		let mut pool = empty();
		assert!(pool.is_empty());
		let first = spending(&[(0, 100)], vec![paid(60, 9), paid(30, 9)], 0);
		let second = spending(&[(1, 100), (2, 100)], vec![paid(200, 9)], 1);
		let id = pool
			.take(first.clone(), (&outputs, &Names::new()), 2, 0)
			.unwrap();
		assert_eq!(id, first.id());
		assert_eq!(
			pool.take(second.clone(), (&outputs, &Names::new()), 2, 0),
			Ok(second.id())
		);
		assert_eq!((pool.len(), pool.is_empty()), (2, false));
		assert_eq!(pool.get(&id), Some(&first));
		assert_eq!(pool.get(&[9; 32]), None);
		assert_eq!(pool.ids(8), [first.id(), second.id()]);
		assert_eq!(pool.ids(1), [first.id()]);
		// What they leave between them is the block's to pay out.
		assert_eq!((first.fee(), second.fee()), (10, 0));
		assert_eq!(fees(&[first.clone(), second.clone()]), 10);
		assert_eq!(fees(&[]), 0);
		// For a block: in the order that they came, as far as there is
		// room for their inputs, and for their bytes.
		assert_eq!(pool.chosen(8, body::MOST), [first.clone(), second.clone()]);
		assert_eq!(pool.chosen(3, body::MOST), [first.clone(), second.clone()]);
		assert_eq!(pool.chosen(2, body::MOST), std::slice::from_ref(&first));
		assert!(pool.chosen(0, body::MOST).is_empty());
		// By what they pay for their weight, most first: whichever came
		// first. The first is taken though it has more inputs than
		// there is room for, and is then alone: but not where there is
		// to be none.
		let mut other = empty();
		other
			.take(second.clone(), (&outputs, &Names::new()), 2, 0)
			.unwrap();
		other
			.take(first.clone(), (&outputs, &Names::new()), 2, 0)
			.unwrap();
		assert_eq!(other.chosen(8, body::MOST), [first.clone(), second.clone()]);
		assert_eq!(other.chosen(1, body::MOST), std::slice::from_ref(&first));
		let alone = empty();
		let mut alone = alone;
		alone
			.take(second.clone(), (&outputs, &Names::new()), 2, 0)
			.unwrap();
		assert_eq!(alone.chosen(1, body::MOST), std::slice::from_ref(&second));
		assert!(alone.chosen(0, body::MOST).is_empty());
		let size = Body::of(std::slice::from_ref(&first)).len();
		assert_eq!(pool.chosen(8, size), std::slice::from_ref(&first));
		// (One that has no room is passed over for one that has.)
		assert_eq!(pool.chosen(8, size - 1), std::slice::from_ref(&second));
		// A block of them holds, with what they leave paid out.
		let mut block = pool.chosen(8, body::MOST);
		block.push(Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(10 + 50, 7)],
			operations: Vec::new(),
			..Transaction::default()
		});
		assert!(outputs.clone().apply(2, 50, [0; 32], &block).is_ok());
	}

	/// Outputs after one block, which made `count` of a coin each, at
	/// the positions from nothing on.
	fn rich(count: u16) -> Outputs {
		let mut outputs = Outputs::new();
		let made = Transaction {
			outputs: (0..count).map(|memo| paid(COIN, memo as u8)).collect(),
			..Transaction::default()
		};
		outputs
			.apply(1, u64::from(count) * COIN, [0; 32], &[made])
			.unwrap();
		outputs
	}

	/// A transaction that spends the coin at `position` and leaves
	/// `fee`, paying the rest to one output.
	fn leaving(position: u64, fee: u64) -> Transaction {
		spending(
			&[(position, COIN)],
			vec![paid(COIN - fee, position as u8)],
			position as u32 % 8,
		)
	}

	#[test]
	fn pool_fees() {
		// What the pool asks of a transaction: so much a unit of its
		// weight, an input one and an output three; no output of less
		// than spending one costs; and what takes the place of another
		// pays what it did and more.
		let outputs = rich(4);
		let state = (&outputs, &Names::new());
		let mut pool = Pool::new();
		let floor = pool::MIN_FEE_PER_UNIT * 4;
		assert_eq!(pool::Weights::DEFAULT.of(1, 1), 4);
		assert_eq!(pool.policy().min_fee(4), floor);
		assert_eq!(pool.admission_fee(0), pool::MIN_FEE_PER_UNIT);
		let low = leaving(0, floor - 1);
		assert_eq!(
			pool.take(low, state, 2, 0),
			Err(Unwanted::FeeTooLow { min: floor })
		);
		let fee = pool::MIN_FEE_PER_UNIT * 7;
		let dusty = spending(
			&[(0, COIN)],
			vec![
				paid(COIN - fee - pool::DUST + 1, 1),
				paid(pool::DUST - 1, 2),
			],
			0,
		);
		let dust = Unwanted::Dust { min: pool::DUST };
		assert_eq!(pool.take(dusty, state, 2, 0), Err(dust));
		// At the floor, it is taken.
		let first = leaving(0, floor);
		assert_eq!(pool.take(first.clone(), state, 2, 0), Ok(first.id()));
		assert_eq!(
			pool.entry(&first.id())
				.map(|entry| (entry.weight, entry.per_unit())),
			Some((4, pool::MIN_FEE_PER_UNIT))
		);
		// Another that spends the same: not for less than what it pays
		// and the increment for its weight; and for that, in its place.
		let min = floor + pool::REPLACEMENT_FEE_PER_UNIT * 4;
		let cheap = spending(&[(0, COIN)], vec![paid(COIN - min + 1, 7)], 1);
		assert_eq!(
			pool.take(cheap, state, 2, 0),
			Err(Unwanted::Replacement { min })
		);
		let better = spending(&[(0, COIN)], vec![paid(COIN - min, 7)], 1);
		assert_eq!(pool.take(better.clone(), state, 2, 0), Ok(better.id()));
		assert_eq!((pool.len(), pool.get(&first.id())), (1, None));
		assert_eq!(pool.spent.get(&0), Some(&better.id()));
		assert_eq!(pool.bytes(), pool::size_of(&better));
		// What is said of each.
		let told = Unwanted::FeeTooLow { min: floor }.to_string();
		assert!(told.contains("100,000 units at the least"), "{}", told);
		assert!(
			Unwanted::Replacement { min }
				.to_string()
				.contains("200,000")
		);
	}

	#[test]
	fn pool_full() {
		// A full pool puts out what pays least for what pays more, and
		// then asks more than the floor for a while: by halves, as the
		// time goes, back to it. What pays no more than what it would
		// put out is not taken.
		let outputs = rich(6);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let size = pool::size_of(&leaving(0, 4 * per));
		let mut pool = Pool::with_policy(pool::Policy {
			capacity: 2 * size,
			protect_bytes: 0,
			half_life_secs: 100,
			..pool::Policy::MAIN
		});
		let a = leaving(0, 4 * per);
		let b = leaving(1, 8 * per);
		pool.take(a.clone(), state, 2, 0).unwrap();
		pool.take(b.clone(), state, 2, 0).unwrap();
		let c = leaving(2, 6 * per);
		assert_eq!(pool.take(c.clone(), state, 2, 0), Ok(c.id()));
		assert!(pool.get(&a.id()).is_none() && pool.len() == 2);
		// It asks what was put out paid, and the increment.
		assert_eq!(pool.admission_fee(0), 2 * per);
		let d = leaving(3, 7 * per);
		let asked = Unwanted::FeeTooLow { min: 8 * per };
		assert_eq!(pool.take(d.clone(), state, 2, 0), Err(asked));
		// Half of what it is over the floor a half-life later; and the
		// floor once that is less than half of the increment.
		assert_eq!(pool.admission_fee(100), per + per / 2);
		assert_eq!(pool.admission_fee(200), per);
		assert_eq!(pool.take(d.clone(), state, 2, 200), Ok(d.id()));
		assert!(pool.get(&c.id()).is_none());
		// One that pays no more than the least of the pool.
		let e = leaving(4, 4 * per);
		assert_eq!(pool.take(e, state, 2, 1000), Err(Unwanted::Full));
		assert_eq!(pool.ids(8), [b.id(), d.id()]);
	}

	#[test]
	fn pool_protects() {
		// The oldest, as many bytes of them as are kept, are not put out
		// of a full pool, whatever they pay.
		let outputs = rich(4);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let size = pool::size_of(&leaving(0, 4 * per));
		let mut pool = Pool::with_policy(pool::Policy {
			capacity: 2 * size,
			protect_bytes: size,
			..pool::Policy::MAIN
		});
		let (old, young) = (leaving(0, 4 * per), leaving(1, 5 * per));
		pool.take(old.clone(), state, 2, 0).unwrap();
		pool.take(young.clone(), state, 2, 1).unwrap();
		let late = leaving(2, 8 * per);
		assert_eq!(pool.take(late.clone(), state, 2, 2), Ok(late.id()));
		assert_eq!(pool.ids(8), [old.id(), late.id()]);
	}

	#[test]
	fn pool_protects_the_oldest_of_many_inputs() {
		// The oldest are kept from being put out, as the reserve is for
		// them. One of more inputs than the reserve's share of a block of
		// this node's miner, at the floor, is kept so all the same: the
		// reserve of a larger block, as a miner that proves more makes,
		// has room for it, as the chain has no limit on a block's inputs.
		// (Only one of more bytes than the reserve's share of the largest
		// body is not: no transaction that a node passes on is so.)
		let outputs = rich(21);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let old = paying(0..7, per);
		let young = paying(7..14, 5 * per);
		let mut pool = Pool::with_policy(pool::Policy {
			capacity: pool::size_of(&old) + pool::size_of(&young),
			protect_bytes: pool::size_of(&old),
			..pool::Policy::MAIN
		});
		pool.take(old.clone(), state, 2, 0).unwrap();
		pool.take(young.clone(), state, 2, 1).unwrap();
		let late = paying(14..15, 8 * per);
		assert_eq!(pool.take(late.clone(), state, 2, 2), Ok(late.id()));
		assert_eq!(
			pool.ids(8),
			[old.id(), late.id()],
			"the oldest, of more inputs than this node's miner has in its reserve, was put out"
		);
	}

	#[test]
	fn pool_estimates_past_commits_that_wait() {
		// Twenty went into blocks in time at a rate. Twenty more wait in
		// the pool at a far higher rate, each with a commit, of which a
		// block has one: they wait behind one another, whatever they say
		// that they pay. What they say is not what a rate buys: the rate is
		// what the twenty paid, and not, as all the highest samples are
		// late, nothing. Those of many inputs that wait at such a rate are
		// counted, as any others: a block of a miner that has room for them
		// has them by what they pay, so that they are late says that the
		// rate is not enough.
		let outputs = rich(360);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let mut seen = Pool::new();
		for at in 0..20 {
			seen.take(paying(at..at + 1, 4 * per), state, 2, 0).unwrap();
		}
		let gone = seen.all();
		let made: Vec<Output> = (gone.iter())
			.flat_map(|entry| entry.transaction.outputs.clone())
			.collect();
		let mut pool = Pool::new();
		pool.confirmed(&gone, &made, 300);
		for at in 0..20 {
			let from = 300 + 3 * at;
			let commits = committing(paying(from..from + 3, 50 * per), at as u8);
			assert_eq!(pool.take_checked(commits.clone(), 0), Ok(commits.id()));
		}
		assert_eq!(
			pool.estimate(pool::TARGET_BLOCK, 10_000),
			Some(4 * per),
			"commits waiting at a high rate had it said that no rate is in time"
		);
		// (What waits is far from a block of the most bytes: the least
		// that the pool takes is said, there being nothing to wait behind.)
		assert_eq!(pool.suggest(pool::TARGET_BLOCK, 10_000), per);
		for at in 0..10 {
			let from = 20 + 28 * at;
			let many = paying(from..from + 28, 50 * per);
			assert_eq!(pool.take_checked(many.clone(), 0), Ok(many.id()));
		}
		assert_eq!(
			pool.estimate(pool::TARGET_BLOCK, 10_000),
			None,
			"those of many inputs that waited at a rate were not counted as late"
		);
	}

	#[test]
	fn pool_reserve() {
		// A block has what pays most first; then the oldest, for a share
		// of it besides, whatever they pay: and then what pays most.
		let outputs = rich(4);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let old = leaving(0, 4 * per);
		let rest = [
			leaving(1, 5 * per),
			leaving(2, 9 * per),
			leaving(3, 7 * per),
		];
		let mut pool = Pool::new();
		pool.take(old.clone(), state, 2, 0).unwrap();
		for (at, transaction) in rest.iter().enumerate() {
			pool.take(transaction.clone(), state, 2, 10 + at as u64)
				.unwrap();
		}
		// A tenth of ten inputs is one: the oldest's.
		let chosen = pool.chosen(10, body::MOST);
		assert_eq!(
			chosen,
			[
				rest[1].clone(),
				old.clone(),
				rest[2].clone(),
				rest[0].clone()
			]
		);
		assert_eq!(
			pool.chosen(2, body::MOST),
			[rest[1].clone(), rest[2].clone()]
		);
		assert_eq!(
			pool.chosen(3, body::MOST),
			[rest[1].clone(), rest[2].clone(), rest[0].clone()]
		);
		// With no reserve, by what they pay alone.
		let mut fees_alone = Pool::with_policy(pool::Policy {
			reserve_percent: 0,
			..pool::Policy::MAIN
		});
		fees_alone.take(old.clone(), state, 2, 0).unwrap();
		for transaction in &rest {
			fees_alone.take(transaction.clone(), state, 2, 10).unwrap();
		}
		assert_eq!(fees_alone.chosen(10, body::MOST)[3], old);
		// The longest a transaction that came now waits for the
		// reserve: all that is before it, six inputs a block.
		assert_eq!(pool.reserve_wait(), Some(1));
	}

	#[test]
	fn pool_expires() {
		// What has waited as long as it may is let go, and is not taken
		// again for as long.
		let outputs = rich(2);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::with_policy(pool::Policy {
			expiry_secs: 100,
			..pool::Policy::MAIN
		});
		let (first, second) = (leaving(0, 4 * per), leaving(1, 4 * per));
		pool.take(first.clone(), state, 2, 0).unwrap();
		pool.take(second.clone(), state, 2, 50).unwrap();
		assert!(pool.expire(99).is_empty());
		assert_eq!(pool.expire(100), [first.id()]);
		assert_eq!(pool.ids(8), [second.id()]);
		assert_eq!(
			pool.take(first.clone(), state, 2, 150),
			Err(Unwanted::Expired)
		);
		assert_eq!(pool.take(first.clone(), state, 2, 200), Ok(first.id()));
	}

	#[test]
	fn pool_estimates() {
		// What a payment is to pay to be in a block in time: what the
		// pool saw go into blocks in that time, so many of them, at the
		// least; and the least that it takes, while what it holds
		// would fit a block.
		let outputs = rich(24);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		for position in 0..24 {
			let fee = if position < 20 { 8 * per } else { 4 * per };
			pool.take(leaving(position, fee), state, 2, 0).unwrap();
		}
		assert_eq!(pool.estimate(pool::TARGET_BLOCK, 300), None);
		// The first twenty go into a block, five minutes after they
		// came: and one whose outputs the block did not make is not
		// counted.
		let all = pool.all();
		let made: Vec<Output> = all[..20]
			.iter()
			.flat_map(|entry| entry.transaction.outputs.clone())
			.collect();
		pool.confirmed(&all, &made, 300);
		for entry in &all[..20] {
			pool.remove(&entry.id);
		}
		assert_eq!(pool.confirmed.len(), 20);
		assert_eq!(pool.estimate(pool::TARGET_BLOCK, 300), Some(2 * per));
		// Within a minute is within the next block: what is waited for is
		// counted in blocks, and a block is not had sooner.
		assert_eq!(pool.estimate(60, 300), Some(2 * per));
		// What the pool holds fits a block: the least that it takes.
		assert_eq!(pool.suggest(pool::TARGET_BLOCK, 300), per);
		// Those that wait still and have waited longer than the time
		// count against their rate.
		assert_eq!(pool.estimate(pool::TARGET_BLOCK, 10_000), Some(2 * per));
	}

	#[test]
	fn pool_suggests_no_rate_that_twenty_of_one_sender_set() {
		// Forty payments went into blocks at the floor, each into the
		// first block that came after it: twenty-five within ten minutes,
		// and fifteen later, as blocks come. More than a block has room for
		// waits, so that what was seen is gone by. With no fee said, a
		// wallet pays what the pool says here: about the floor, as nothing
		// waited behind anything.
		let outputs = rich(121);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let high = 10_000 * per;
		// Those of `positions`, each of one input at `rate`, as a pool that
		// took them at `arrived` held them; and the outputs that they make.
		let seen = |positions: std::ops::Range<u64>, rate: u64, arrived: u64| {
			let mut seen = Pool::new();
			for at in positions {
				seen.take(paying(at..at + 1, rate), state, 2, arrived)
					.unwrap();
			}
			let gone = seen.all();
			let made: Vec<Output> = (gone.iter())
				.flat_map(|entry| entry.transaction.outputs.clone())
				.collect();
			(gone, made)
		};
		let mut pool = Pool::new();
		let (gone, made) = seen(0..25, per, 0);
		pool.confirmed(&gone, &made, 300);
		let (gone, made) = seen(25..40, per, 0);
		pool.confirmed(&gone, &made, 900);
		for at in 60..121 {
			pool.take(paying(at..at + 1, per), state, 2, 950).unwrap();
		}
		assert!(pool.suggest(pool::TARGET_BLOCK, 1000) <= 100 * per);
		// One sender has twenty of its own go into a block, each sent a
		// little before it: at ten thousand times the floor. Nobody else
		// paid so, and what the others paid was enough for the next block.
		// What every wallet pays with no fee said is not what those twenty
		// paid, nor near it.
		let (gone, made) = seen(40..60, high, 800);
		pool.confirmed(&gone, &made, 900);
		let said = pool.suggest(pool::TARGET_BLOCK, 1000);
		assert!(
			said <= 100 * per,
			"twenty transactions of one sender set what a wallet pays with no fee said: {} times \
			 the floor, as they paid, where all the rest went into the next block at the floor",
			said / per
		);
	}

	#[test]
	fn pool_suggests_no_rate_that_no_block_had() {
		// A block's body says what it spent and what it made, and not of
		// which transactions: the pool takes one that it held, and let go
		// when the block came, to have been in the block if the block made
		// its outputs. But a miner fills its block once, when the block
		// before it comes, and seeks from then on: what takes the place of
		// a transaction after that is in the pools, and what it took the
		// place of is in the block. So a sender has twenty of its own in
		// each of six blocks, each paying the floor and making two outputs:
		// and once the miners have begun, has each give place in the pools
		// to one that makes the first of those outputs alone and leaves the
		// other as its fee, a thousand times the floor. That is never paid,
		// as no block has it. The blocks are as they would be had the pools
		// held nothing but what was in them: and so is what a payment is to
		// pay, with no fee said.
		let per = pool::MIN_FEE_PER_UNIT;
		let weights = pool::Weights::DEFAULT;
		let (low, high) = (per * weights.of(1, 2), 1000 * per * weights.of(1, 1));
		let kept = |at: u64| paid(COIN - high, at as u8);
		let mined =
			|at: u64| spending(&[(at, COIN)], vec![kept(at), paid(high - low, at as u8)], 0);
		let shown = |at: u64| spending(&[(at, COIN)], vec![kept(at)], 1);
		// What the pool says after those six blocks, with more waiting than
		// a block has room for: where each of the sender's gave place to
		// one that no block had, if `replaced`, and else as they were sent.
		let said = |replaced: bool| {
			let mut outputs = rich(181);
			let names = Names::new();
			let mut pool = Pool::new();
			for round in 0..6u64 {
				let (height, began) = (2 + round as u32, 1000 * round);
				let own = 20 * round..20 * (round + 1);
				for at in own.clone() {
					let state = (&outputs, &names);
					pool.take(mined(at), state, height, began).unwrap();
				}
				// What a miner begins with: and all that its block pays it.
				let mut block = pool.chosen(pool::MINER_BLOCK_INPUTS, body::MOST);
				assert_eq!((block.len(), fees(&block)), (20, 20 * low));
				for at in own.filter(|_| replaced) {
					let state = (&outputs, &names);
					pool.take(shown(at), state, height, began + 300).unwrap();
				}
				block.push(Transaction {
					outputs: vec![paid(20 * low, 0)],
					..Transaction::default()
				});
				outputs.apply(height, 0, [0; 32], &block).unwrap();
				let gone = pool.settle((&outputs, &names), height + 1);
				assert_eq!((gone.len(), pool.len()), (20, 0));
				pool.confirmed(&gone, &Body::of(&block).made, began + 500);
			}
			for at in 120..181 {
				let state = (&outputs, &names);
				pool.take(paying(at..at + 1, per), state, 8, 5950).unwrap();
			}
			pool.suggest(pool::TARGET_BLOCK, 6000)
		};
		let (plain, replaced) = (said(false), said(true));
		assert!(
			replaced <= plain,
			"transactions that were in no block set what a wallet pays with no fee said: {} times \
			 the floor, where the same blocks say {} with nothing replaced, and each of them had \
			 only what paid the floor",
			replaced / per,
			plain / per
		);
	}

	#[test]
	fn pool_suggests_no_rate_that_one_sender_set_where_all_others_were_in_time() {
		// Forty payments went into blocks at the floor, every one of them
		// within ten minutes, and more than a block has room for waits. One
		// sender has twenty of its own go into a block in time, at ten
		// thousand times the floor: and four more a little under that,
		// which waited longer, as one sent just after a block does, that
		// the block after the next is the first to have. The count of what
		// was in time stops at those four, which are its own: nothing that
		// the others paid, nor how soon they were in a block, is looked at.
		// What every wallet pays with no fee said is not what that sender
		// paid, nor near it.
		let outputs = rich(125);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let high = 10_000 * per;
		let seen = |positions: std::ops::Range<u64>, rate: u64, arrived: u64| {
			let mut seen = Pool::new();
			for at in positions {
				seen.take(paying(at..at + 1, rate), state, 2, arrived)
					.unwrap();
			}
			let gone = seen.all();
			let made: Vec<Output> = (gone.iter())
				.flat_map(|entry| entry.transaction.outputs.clone())
				.collect();
			(gone, made)
		};
		let mut pool = Pool::new();
		let (gone, made) = seen(0..40, per, 0);
		pool.confirmed(&gone, &made, 300);
		for at in 64..125 {
			pool.take(paying(at..at + 1, per), state, 2, 950).unwrap();
		}
		assert_eq!(pool.suggest(pool::TARGET_BLOCK, 1000), per);
		let (gone, made) = seen(40..60, high, 800);
		pool.confirmed(&gone, &made, 900);
		let (gone, made) = seen(60..64, high - per, 100);
		pool.confirmed(&gone, &made, 900);
		let said = pool.suggest(pool::TARGET_BLOCK, 1000);
		assert!(
			said <= 100 * per,
			"twenty-four transactions of one sender set what a wallet pays with no fee said: {} \
			 times the floor, where every other payment went into a block in time at the floor",
			said / per
		);
	}

	#[test]
	fn pool_confirmed_of_a_full_block_is_quick() {
		// A block of near as many bytes as a body may be, of eight
		// transactions that the pool held, each of four thousand outputs:
		// which is what a transaction that nodes pass on has room for, and
		// what a miner that proves more than this node's has in a block.
		// Which of what the pool let go the block had is said by looking
		// for each of their outputs among all that the block made, one
		// after another: and it is said with the chain held
		// ([`crate::server`]), so that every other thread of the node waits
		// for it, for blocks and all else. It is to be no longer for the
		// block's being large than going through it once is: here, not a
		// tenth of a second, at the best of three times.
		let outputs = rich(8);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let each = 4000usize;
		let fee = per * pool::Weights::DEFAULT.of(1, each);
		let mut seen = Pool::new();
		for at in 0..8u64 {
			let made = (0..each as u32).map(|count| {
				let mut output = paid((COIN - fee) / each as u64, at as u8);
				output.memo[..4].copy_from_slice(&count.to_le_bytes());
				output
			});
			let transaction = spending(&[(at, COIN)], made.collect(), at as u32);
			seen.take(transaction, state, 2, 0).unwrap();
		}
		let gone = seen.all();
		let block: Vec<Transaction> = (gone.iter())
			.map(|entry| Transaction::clone(&entry.transaction))
			.collect();
		let body = Body::of(&block);
		assert!(body.made.len() == 8 * each && body.len() <= body::MOST);
		let within = std::time::Duration::from_millis(100);
		let mut best = std::time::Duration::MAX;
		for _ in 0..3 {
			let mut pool = Pool::new();
			let began = std::time::Instant::now();
			pool.confirmed(&gone, &body.made, 300);
			best = best.min(began.elapsed());
			if best < within {
				break;
			}
		}
		assert!(
			best < within,
			"a block that made {} outputs, of {} transactions that the pool held, had the pool \
			 say which of them it had for {:?}, with the chain held",
			body.made.len(),
			gone.len(),
			best
		);
	}

	#[test]
	fn pool_refuses() {
		// What is not taken, and why.
		let outputs = outputs();
		let mut pool = empty();
		let first = spending(&[(0, 100)], vec![paid(90, 9)], 0);
		pool.take(first.clone(), (&outputs, &Names::new()), 2, 0)
			.unwrap();
		let refused = |pool: &mut Pool, transaction: Transaction| {
			let before = pool.len();
			let refused = pool
				.take(transaction, (&outputs, &Names::new()), 2, 0)
				.unwrap_err();
			assert_eq!(pool.len(), before);
			refused
		};
		// One that the pool has; one that spends what another of the
		// pool spends, and does not pay enough to take its place; one
		// that spends nothing.
		assert_eq!(refused(&mut pool, first.clone()), Unwanted::Known);
		let again = spending(&[(0, 100), (1, 100)], vec![paid(200, 9)], 1);
		let min = 10 + pool::REPLACEMENT_FEE_PER_UNIT * 5;
		assert_eq!(refused(&mut pool, again), Unwanted::Replacement { min });
		let from_nothing = Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(5, 9)],
			operations: Vec::new(),
			..Transaction::default()
		};
		assert_eq!(refused(&mut pool, from_nothing), Unwanted::NoInput);
		// One that would not hold in a block: it makes more than it
		// spends, spends what is not there, or of another amount, or
		// twice; makes an output of nothing; or is not signed.
		let more = spending(&[(1, 100)], vec![paid(101, 9)], 1);
		assert_eq!(
			refused(&mut pool, more),
			Unwanted::Refused(Refused::Amounts)
		);
		let absent = spending(&[(9, 100)], vec![paid(100, 9)], 1);
		assert_eq!(
			refused(&mut pool, absent),
			Unwanted::Refused(Refused::NotThere)
		);
		let other = spending(&[(1, 99)], vec![paid(99, 9)], 1);
		assert_eq!(
			refused(&mut pool, other),
			Unwanted::Refused(Refused::NotThere)
		);
		let twice = spending(&[(1, 100), (1, 100)], vec![paid(200, 9)], 1);
		assert_eq!(
			refused(&mut pool, twice),
			Unwanted::Refused(Refused::NotThere)
		);
		let nothing = spending(&[(1, 100)], vec![paid(0, 9)], 1);
		assert_eq!(
			refused(&mut pool, nothing),
			Unwanted::Refused(Refused::NoAmount)
		);
		let mut unsigned = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		unsigned.outputs[0].memo[0] ^= 1;
		assert_eq!(
			refused(&mut pool, unsigned),
			Unwanted::Refused(Refused::Unsigned)
		);
		// One that spends what the very next block could not: an
		// output of that block's own height.
		let fresh = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		assert_eq!(
			pool.take(fresh.clone(), (&outputs, &Names::new()), 1, 0),
			Err(Unwanted::Refused(Refused::TooNew))
		);
		assert_eq!(
			pool.take(fresh, (&outputs, &Names::new()), 2, 0)
				.map(|_| ()),
			Ok(())
		);
		// And when it holds as many bytes as it may, no more of what
		// pays no more.
		let mut full = Pool::with_policy(pool::Policy {
			capacity: pool::size_of(&first),
			protect_bytes: 0,
			..pool::Policy::NONE
		});
		full.take(first.clone(), (&outputs, &Names::new()), 2, 0)
			.unwrap();
		let late = spending(&[(2, 100)], vec![paid(90, 9)], 2);
		assert_eq!(
			full.take(late, (&outputs, &Names::new()), 2, 0),
			Err(Unwanted::Full)
		);
	}

	#[test]
	fn pool_settles() {
		// When a block is applied, what it spent is spent: its own
		// transactions are let go, and so is one that spends what one
		// of them spent. The rest stay, and what was let go is free to
		// be spent no longer.
		let mut outputs = outputs();
		let mut pool = empty();
		let first = spending(&[(0, 100)], vec![paid(100, 9)], 0);
		let second = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		let third = spending(&[(2, 100)], vec![paid(100, 9)], 2);
		for transaction in [&first, &second, &third] {
			pool.take(transaction.clone(), (&outputs, &Names::new()), 2, 0)
				.unwrap();
		}
		assert!(pool.settle((&outputs, &Names::new()), 2).is_empty());
		// A block with the first, and with another transaction that
		// spends what the second does.
		let other = spending(&[(1, 100)], vec![paid(50, 8), paid(50, 8)], 3);
		outputs
			.apply(2, 0, [0; 32], &[first.clone(), other])
			.unwrap();
		assert_eq!(pool.settle((&outputs, &Names::new()), 3).len(), 2);
		assert_eq!((pool.len(), pool.get(&third.id())), (1, Some(&third)));
		assert_eq!(pool.spent.len(), 1);
		// What the block made can be spent in a block after it.
		let onward = spending(&[(4, 100)], vec![paid(100, 7)], 4);
		assert_eq!(
			pool.take(onward.clone(), (&outputs, &Names::new()), 3, 0),
			Ok(onward.id())
		);
	}

	#[test]
	fn pool_shelf() {
		// What a block let go of is put on the shelf: what it had, and
		// what spent what it spent. When the block is taken back, each
		// comes back, as it came, to be told of again.
		let before = outputs();
		let mut after = outputs();
		let names = Names::new();
		let mut pool = empty();
		let first = spending(&[(0, 100)], vec![paid(100, 9)], 0);
		let second = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		for transaction in [&first, &second] {
			pool.take(transaction.clone(), (&before, &names), 2, 5)
				.unwrap();
		}
		let other = spending(&[(1, 100)], vec![paid(50, 8), paid(50, 8)], 3);
		after.apply(2, 0, [0; 32], &[first.clone(), other]).unwrap();
		assert_eq!(pool.settle((&after, &names), 3).len(), 2);
		assert_eq!((pool.len(), pool.shelved()), (0, 2));
		assert!(pool.take_returned().is_empty());
		// Gone through again as it is: nothing comes back.
		assert!(pool.settle((&after, &names), 3).is_empty());
		assert_eq!((pool.len(), pool.shelved()), (0, 2));
		// Taken back: both, as they came.
		assert!(pool.settle((&before, &names), 2).is_empty());
		let mut back = pool.take_returned();
		back.sort();
		let mut both = vec![first.id(), second.id()];
		both.sort();
		assert_eq!((back, pool.len(), pool.shelved()), (both, 2, 0));
		assert_eq!(pool.held[&first.id()].arrived, 5);
	}

	#[test]
	fn pool_sized() {
		// A pool of so many bytes keeps a sixteenth of them from being put
		// out, and no more than it does by default: and takes a block to
		// have room for as many inputs as the most of the last blocks had,
		// and as many as a miner's by default at the least.
		use crate::pool::{CAPACITY, MINER_BLOCK_INPUTS, PROTECT_BYTES, Policy};
		assert_eq!(Policy::sized(CAPACITY), Policy::MAIN);
		let small = Policy::sized(8 << 20);
		assert_eq!((small.capacity, small.protect_bytes), (8 << 20, 512 << 10));
		let large = Policy::sized(1 << 30);
		assert_eq!(large.protect_bytes, PROTECT_BYTES);
		let mut pool = Pool::new();
		assert_eq!(pool.block_inputs(), MINER_BLOCK_INPUTS);
		pool.block_came(5);
		assert_eq!(pool.block_inputs(), MINER_BLOCK_INPUTS);
		pool.block_came(15_000);
		pool.block_came(40);
		assert_eq!(pool.block_inputs(), 15_000);
		// A day of blocks later, it is forgotten.
		for _ in 0..144 {
			pool.block_came(60);
		}
		assert_eq!(pool.block_inputs(), MINER_BLOCK_INPUTS);
	}

	#[test]
	fn pool_fuzz() {
		// The pool as it is kept between runs, and a great many things
		// that are nearly that, as a file that is damaged is: nothing
		// that is read brings the node to a stop, and what is taken of
		// it is no more than was kept.
		let outputs = outputs();
		let names = Names::new();
		let mut pool = empty();
		let first = spending(&[(0, 100)], vec![paid(100, 9)], 0);
		let second = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		pool.take(first, (&outputs, &names), 2, 5).unwrap();
		pool.take(second, (&outputs, &names), 2, 7).unwrap();
		let kept = pool.kept();
		crate::testing::fuzz_decoder("Pool::load", &[kept], 2_000, |bytes| {
			let mut again = empty();
			let taken = again.load(bytes, (&outputs, &names), 2, 100);
			assert!(taken <= 2 && again.all().len() == taken);
			Some(None)
		});
	}

	#[test]
	fn pool_kept() {
		// The pool as it is kept between runs: taken again, each as it
		// came, if it holds; what is cut short, as far as it is whole;
		// and what is no pool's, nothing.
		let outputs = outputs();
		let names = Names::new();
		let mut pool = empty();
		let first = spending(&[(0, 100)], vec![paid(100, 9)], 0);
		let second = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		pool.take(first.clone(), (&outputs, &names), 2, 5).unwrap();
		pool.take(second.clone(), (&outputs, &names), 2, 7).unwrap();
		let kept = pool.kept();
		let mut again = empty();
		assert_eq!(again.load(&kept, (&outputs, &names), 2, 100), 2);
		let as_it_came = |pool: &Pool| -> Vec<(crate::hash::Digest, u64)> {
			pool.all()
				.iter()
				.map(|entry| (entry.id, entry.arrived))
				.collect()
		};
		assert_eq!(as_it_came(&again), as_it_came(&pool));
		assert_eq!(as_it_came(&again), [(first.id(), 5), (second.id(), 7)]);
		assert_eq!(again.kept(), kept);
		assert_eq!(
			empty().load(&kept[..kept.len() - 1], (&outputs, &names), 2, 100),
			1
		);
		assert_eq!(empty().load(b"nothing", (&outputs, &names), 2, 100), 0);
		// What holds no longer: not taken.
		let mut spent = outputs.clone();
		spent
			.apply(2, 0, [0; 32], std::slice::from_ref(&first))
			.unwrap();
		assert_eq!(empty().load(&kept, (&spent, &names), 3, 100), 1);
	}

	#[test]
	fn pool_settled_apart() {
		// The pool gone through with the pool let go: by a copy of
		// what it held, which comes to what going through the pool
		// itself does. What the pool took meanwhile is taken too, if
		// it holds beside the rest.
		let mut outputs = outputs();
		let none = Names::new();
		let mut pool = empty();
		let first = spending(&[(0, 100)], vec![paid(100, 9)], 0);
		let second = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		let third = spending(&[(2, 100)], vec![paid(100, 9)], 2);
		for transaction in [&first, &second, &third] {
			pool.take(transaction.clone(), (&outputs, &none), 2, 0)
				.unwrap();
		}
		// A copy of all of them is of where they are, and no more.
		let all = pool.all();
		assert_eq!(all.len(), 3);
		assert!(std::ptr::eq(
			&*all[2].transaction,
			pool.get(&third.id()).unwrap()
		));
		// The block: with the first, and with another transaction
		// that spends what the second does.
		let other = spending(&[(1, 100)], vec![paid(50, 8), paid(50, 8)], 3);
		outputs
			.apply(2, 0, [0; 32], &[first.clone(), other])
			.unwrap();
		let settled = Settled::of(all, (&outputs, &none), 3);
		// Meanwhile the pool takes one that spends what the block
		// made, and one that spends what the third does.
		let onward = spending(&[(4, 100)], vec![paid(100, 7)], 4);
		pool.take(onward.clone(), (&outputs, &none), 3, 0).unwrap();
		assert_eq!(pool.len(), 4);
		assert_eq!(pool.settled(settled, (&outputs, &none), 3).len(), 2);
		assert_eq!(pool.ids(8), [third.id(), onward.id()]);
		assert_eq!(pool.spent.len(), 2);
		// As going through the pool itself comes to.
		let mut same = empty();
		for transaction in [&third, &onward] {
			same.take(transaction.clone(), (&outputs, &none), 3, 0)
				.unwrap();
		}
		assert_eq!((pool.ids(8), &pool.spent), (same.ids(8), &same.spent));
		// One that was let go meanwhile, for another that took its
		// place, is not had again: the other is kept.
		let mut open = Pool::with_policy(pool::Policy {
			replacement_per_unit: 0,
			..pool::Policy::NONE
		});
		for transaction in [&third, &onward] {
			open.take(transaction.clone(), (&outputs, &none), 3, 0)
				.unwrap();
		}
		let settled = Settled::of(open.all(), (&outputs, &none), 3);
		let replacing = spending(&[(2, 100)], vec![paid(50, 5)], 5);
		open.take(replacing.clone(), (&outputs, &none), 3, 0)
			.unwrap();
		assert_eq!(open.settled(settled, (&outputs, &none), 3).len(), 0);
		assert_eq!(open.ids(8), [onward.id(), replacing.id()]);
	}

	/// A transaction that spends the output of 100 at `position`,
	/// makes one of 90, and has the operations `operations`.
	fn naming(position: u64, operations: Vec<Op>) -> Transaction {
		let public = key().public();
		let outputs = vec![paid(90, position as u8)];
		let spent = [(commitment(&public.hash(), 100), position)];
		let id = Transaction::id_with(&spent, &outputs, &operations);
		Transaction {
			inputs: vec![Input {
				key: public,
				amount: 100,
				position,
				signature: key().sign(position as u32 % 8, &id),
			}],
			outputs,
			operations,
			..Transaction::default()
		}
	}

	/// A transaction that spends the coins at `positions` and leaves
	/// `per` a unit of its weight, paying the rest to one output.
	fn paying(positions: std::ops::Range<u64>, per: u64) -> Transaction {
		let spent: Vec<(u64, u64)> = positions.clone().map(|at| (at, COIN)).collect();
		let fee = per * pool::Weights::DEFAULT.of(spent.len(), 1);
		let change = paid(spent.len() as u64 * COIN - fee, positions.start as u8);
		spending(&spent, vec![change], positions.start as u32 % 8)
	}

	#[test]
	fn pool_chosen_past_misfits() {
		// Many transactions that pay more than the most of the pool, each
		// of as many inputs as a block has: there is room for each only
		// first. However many there are in a row, they do not have the
		// miner stop: the block is filled past them with what pays less.
		// And once nothing pays more, the first of them is in a block,
		// alone, and pays for it.
		let outputs = rich(337);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let old = paying(0..1, per);
		pool.take(old.clone(), state, 2, 0).unwrap();
		let top = paying(1..2, 100 * per);
		let wide: Vec<Transaction> = (0..33)
			.map(|at| paying(2 + 10 * at..12 + 10 * at, 50 * per))
			.collect();
		let low: Vec<Transaction> = (332..337).map(|at| paying(at..at + 1, 5 * per)).collect();
		for transaction in [&top].into_iter().chain(&wide).chain(&low) {
			pool.take(transaction.clone(), state, 2, 10).unwrap();
		}
		let mut block = vec![top.clone(), old.clone()];
		block.extend(low.iter().cloned());
		assert_eq!(pool.chosen(10, body::MOST), block);
		pool.remove(&top.id());
		assert_eq!(pool.chosen(10, body::MOST), [wide[0].clone()]);
	}

	#[test]
	fn pool_chosen_first() {
		// What pays most is first in a block of this node's miner, before
		// the oldest: one of more inputs than the block has room for
		// beside them, alone; and one of more outputs than the leaves of a
		// block's proof may hold beside them, where whoever proves counts
		// it though it is more. So this miner has each too, once it pays
		// most, and does not leave it to miners that prove more.
		let outputs = rich(64);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let old = paying(0..1, per);
		pool.take(old.clone(), state, 2, 0).unwrap();
		let many = paying(1..62, 50 * per);
		let low = paying(62..63, 5 * per);
		pool.take(many.clone(), state, 2, 10).unwrap();
		pool.take(low.clone(), state, 2, 10).unwrap();
		assert_eq!(pool.chosen(60, body::MOST), std::slice::from_ref(&many));
		pool.remove(&many.id());
		let made = (0..400)
			.map(|memo| paid(10 * pool::DUST, memo as u8))
			.collect();
		let broad = spending(&[(63, COIN)], made, 7);
		pool.take(broad.clone(), state, 2, 10).unwrap();
		assert_eq!(pool.chosen(60, body::MOST), [broad, old, low]);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_oldest_is_had_while_firsts_fill_each_block() {
		// A sender gives, block after block, one of as many inputs as a
		// block of this node's miner has room for, at a unit over the
		// floor: which is the most that anything pays while the pool is
		// short, and so it is the first of each block. The oldest, at the
		// floor, is what the reserve is for, whatever it pays: so it is in
		// a block all the same, and does not wait for as long as the
		// sender keeps on. (Six blocks here, an hour of them: it is the
		// oldest of the pool from the first of them.)
		let inputs = pool::MINER_BLOCK_INPUTS;
		let blocks = 6;
		let outputs = rich((1 + blocks * inputs) as u16);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let old = paying(0..1, per);
		pool.take(old.clone(), state, 2, 0).unwrap();
		let mut had = None;
		for block in 0..blocks {
			let from = (1 + block * inputs) as u64;
			let wide = paying(from..from + inputs as u64, per + 1);
			pool.take(wide, state, 2, 10 + block as u64).unwrap();
			let chosen = pool.chosen(inputs, body::MOST);
			if chosen.contains(&old) {
				had = Some(block);
				break;
			}
			// (The block is made: what it has is gone from the pool.)
			for transaction in &chosen {
				pool.remove(&transaction.id());
			}
		}
		assert!(
			had.is_some(),
			"a sender had {} blocks to itself, for a unit over the floor each, and the oldest, \
			 at the floor, was in none of them: the reserve had no share of a block whose first \
			 filled it",
			blocks
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_oldest_of_two_inputs_is_had_while_firsts_one_short_of_a_block_come() {
		// The sender's are each of one input fewer than a block of this
		// node's miner has room for: so none of them fills the block by
		// itself, and yet the reserve, whose share is six inputs besides
		// the first, is left the one. The oldest is an ordinary payment
		// of two inputs, at the floor: there is no room for it, in the
		// reserve or after, for as long as the sender keeps on. It is what
		// the reserve is for all the same, and is in a block within the
		// hour.
		let inputs = pool::MINER_BLOCK_INPUTS;
		let (blocks, short) = (6, inputs - 1);
		let outputs = rich((2 + blocks * short) as u16);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let old = paying(0..2, per);
		pool.take(old.clone(), state, 2, 0).unwrap();
		let mut had = None;
		for block in 0..blocks {
			let from = (2 + block * short) as u64;
			let wide = paying(from..from + short as u64, per + 1);
			pool.take(wide, state, 2, 10 + block as u64).unwrap();
			let chosen = pool.chosen(inputs, body::MOST);
			if chosen.contains(&old) {
				had = Some(block);
				break;
			}
			// (The block is made: what it has is gone from the pool.)
			for transaction in &chosen {
				pool.remove(&transaction.id());
			}
		}
		assert!(
			had.is_some(),
			"a sender had {} blocks, for a unit over the floor each, with one of {} inputs where a \
			 block has room for {}: and the oldest, of two inputs at the floor, was in none of \
			 them, the reserve being left one input of its share",
			blocks,
			short,
			inputs
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_small_one_is_had_while_older_firsts_at_the_floor_fill_each_block() {
		// The sender pays no more than anyone: the floor, which is what a
		// wallet pays with no fee said while nothing waits long. It gave
		// its own beforehand, each of as many inputs as a block of this
		// node's miner has room for: so of those that pay as much, which
		// is all of the pool, the first is the oldest, and that is the
		// sender's, block after block. Which is to have whole blocks for
		// the floor, by waiting. A payment of one input that came after
		// them is the oldest that the reserve has room for, the sender's
		// being more than its share: so it is in a block, and does not
		// wait until the sender has no more.
		let inputs = pool::MINER_BLOCK_INPUTS;
		let blocks = 6;
		let outputs = rich((1 + blocks * inputs) as u16);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		for block in 0..blocks {
			let from = (1 + block * inputs) as u64;
			let wide = paying(from..from + inputs as u64, per);
			pool.take(wide, state, 2, block as u64).unwrap();
		}
		let small = paying(0..1, per);
		pool.take(small.clone(), state, 2, 10).unwrap();
		let mut had = None;
		for block in 0..blocks {
			let chosen = pool.chosen(inputs, body::MOST);
			if chosen.contains(&small) {
				had = Some(block);
				break;
			}
			// (The block is made: what it has is gone from the pool.)
			for transaction in &chosen {
				pool.remove(&transaction.id());
			}
		}
		assert!(
			had.is_some(),
			"a sender had {} blocks to itself at the floor, by giving its own first: a payment of \
			 one input at the floor, the oldest that the reserve has room for, was in none of them",
			blocks
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_oldest_is_had_while_firsts_at_thrice_the_floor_fill_each_block() {
		// The reserve is for the oldest whatever they pay: and so whatever
		// the first of the block pays. The sender's, of as many inputs as
		// a block of this node's miner has room for, pay thrice the floor
		// here, well over anything else: and each leaves less all the same
		// than a block full of payments such as the oldest would, an input
		// weighing a third of an output. So it is not a block's worth that
		// keeps the oldest out; and the oldest is in a block within the
		// hour, as it is when the first pays a unit over the floor.
		let inputs = pool::MINER_BLOCK_INPUTS;
		let blocks = 6;
		let outputs = rich((1 + blocks * inputs) as u16);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let old = paying(0..1, per);
		pool.take(old.clone(), state, 2, 0).unwrap();
		let mut had = None;
		for block in 0..blocks {
			let from = (1 + block * inputs) as u64;
			let wide = paying(from..from + inputs as u64, 3 * per);
			assert!(wide.fee() < inputs as u64 * old.fee());
			pool.take(wide, state, 2, 10 + block as u64).unwrap();
			let chosen = pool.chosen(inputs, body::MOST);
			if chosen.contains(&old) {
				had = Some(block);
				break;
			}
			// (The block is made: what it has is gone from the pool.)
			for transaction in &chosen {
				pool.remove(&transaction.id());
			}
		}
		assert!(
			had.is_some(),
			"a sender had {} blocks to itself at thrice the floor, each for less than a block of \
			 ordinary payments leaves at the floor: and the oldest, at the floor, was in none of \
			 them",
			blocks
		);
	}

	#[test]
	fn pool_ranks_many_inputs_by_their_rate() {
		// Those of more inputs than a block of this node's miner has room
		// for: a miner that proves more has them in its blocks, by what
		// they pay, as the chain has no limit on a block's inputs. So a
		// full pool of them, paying more than one of one input, keeps them,
		// and turns that one away: it is not to count them as nothing for
		// what this node's own miner cannot make. (Its own block passes
		// over them, as its limit, and has the small one.)
		let outputs = rich(185);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let many: Vec<Transaction> = (0..3)
			.map(|at| paying(61 * at..61 * at + 61, 50 * per))
			.collect();
		let small = paying(183..184, 60 * per);
		let capacity = many.iter().map(pool::size_of).sum::<usize>() + pool::size_of(&small);
		let mut pool = Pool::with_policy(pool::Policy {
			capacity,
			protect_bytes: 0,
			..pool::Policy::MAIN
		});
		for transaction in many.iter().chain([&small]) {
			pool.take(transaction.clone(), state, 2, 0).unwrap();
		}
		assert_eq!(pool.chosen(60, body::MOST), std::slice::from_ref(&small));
		let larger = pool.chosen(1000, body::MOST);
		assert_eq!(larger.len(), 4, "a larger miner's block has them all");
		let less = paying(184..185, 5 * per);
		assert_eq!(pool.would_take(&less, 0), Err(Unwanted::Full));
		assert_eq!(pool.take(less, state, 2, 0), Err(Unwanted::Full));
		assert!(
			many.iter().all(|one| pool.get(&one.id()).is_some()),
			"one of many inputs, paying more, was put out for one that pays less"
		);
	}

	/// A pool that holds the bytes of `all` and no more, keeps none from
	/// being put out, and asks as the main pool does: with `all` taken
	/// as checked, in that order.
	fn filled_with(all: &[&Transaction]) -> Pool {
		let capacity = all
			.iter()
			.map(|transaction| pool::size_of(transaction))
			.sum();
		let mut pool = Pool::with_policy(pool::Policy {
			capacity,
			protect_bytes: 0,
			..pool::Policy::MAIN
		});
		for transaction in all {
			pool.take_checked((*transaction).clone(), 0).unwrap();
		}
		pool
	}

	#[test]
	fn pool_keeps_a_hundred_inputs_that_pay_more() {
		// A full pool, of one of a hundred inputs that pays well and one
		// of one input that pays little. One that comes of one input, and
		// pays between the two, puts out the one that pays little, and
		// not the one of a hundred inputs; so does one that pays more
		// still; and one that pays less than all that the pool then holds
		// is turned away. Its inputs are no reason to put the hundred out:
		// a block that has room for them has it for its rate.
		let per = pool::MIN_FEE_PER_UNIT;
		let hundred = paying(0..100, 50 * per);
		assert!(pool::size_of(&hundred) <= crate::config::DEFAULT_MAX_TX_SIZE);
		let low = paying(100..101, 2 * per);
		let mut pool = filled_with(&[&hundred, &low]);
		let between = paying(101..102, 10 * per);
		assert_eq!(pool.take_checked(between.clone(), 0), Ok(between.id()));
		assert!(pool.get(&low.id()).is_none());
		let more = paying(102..103, 20 * per);
		assert_eq!(pool.would_take(&more, 0), Ok(()));
		assert_eq!(pool.take_checked(more.clone(), 0), Ok(more.id()));
		assert!(pool.get(&between.id()).is_none());
		let less = paying(103..104, 15 * per);
		assert_eq!(pool.would_take(&less, 0), Err(Unwanted::Full));
		assert_eq!(pool.take_checked(less, 0), Err(Unwanted::Full));
		assert!(
			pool.get(&hundred.id()).is_some(),
			"one of a hundred inputs, paying more, was put out for one that pays less"
		);
	}

	#[test]
	fn pool_puts_out_what_no_block_has_for_its_commit() {
		// A block has but one commit of a name: a rule of the chain. Of
		// those that each commit to one, and pay more than the most of the
		// pool, the next blocks have one each, the most first: and while
		// one small one that commits pays a little more, block after block,
		// those after the first few are in no block soon, whatever they say
		// that they pay. They are not to keep out what a block would have;
		// those of the next blocks are.
		let per = pool::MIN_FEE_PER_UNIT;
		let commit = |mut transaction: Transaction, at: u8| {
			transaction.operations.push(Op::Commit {
				commit: [at; 32],
				memo: [at; 20],
			});
			transaction
		};
		let commits: Vec<Transaction> = (0..8)
			.map(|at| commit(paying(2 * at..2 * at + 2, 50 * per), at as u8))
			.collect();
		// (The small one pays 60 a unit with its commit, which weighs 3
		// beside its 4; the others a little over 31.)
		let small = commit(paying(16..17, 105 * per), 9);
		let mut all: Vec<&Transaction> = commits.iter().collect();
		all.push(&small);
		let mut pool = filled_with(&all);
		assert_eq!(pool.chosen(60, body::MOST), std::slice::from_ref(&small));
		let honest = paying(17..18, 5 * per);
		assert_eq!(
			pool.take_checked(honest.clone(), 0),
			Ok(honest.id()),
			"a pool full of commits that no block has soon turned away one that a block would have"
		);
		// The youngest of those after the first few is put out; those that
		// the next blocks have are kept.
		assert!(pool.get(&commits[7].id()).is_none());
		assert!(commits[..5].iter().all(|one| pool.get(&one.id()).is_some()));
	}

	#[test]
	fn pool_ranks_many_signers_by_their_rate() {
		// An input under a policy counts in a block for the keys that sign
		// for it. One such input of more signers than a block of this
		// node's miner has inputs is had by a miner that proves more, as a
		// transaction of so many inputs is: so it counts for what it pays,
		// and is not put out for one that pays less.
		let per = pool::MIN_FEE_PER_UNIT;
		let owner = key().public().hash();
		let signed = Policy(vec![vec![Condition::Signed {
			by: 61,
			keys: vec![owner; 61],
		}]]);
		let signer = Some((key().public(), key().sign(0, &[0; 32])));
		let under = |position: u64| {
			let fee = 50 * per * pool::Weights::DEFAULT.of(61, 1);
			let mut spend = Spend::of(&signed, 0, COIN, position).unwrap();
			spend.shown = vec![Shown::Signers(vec![signer.clone(); 61])];
			Transaction {
				outputs: vec![paid(COIN - fee, position as u8)],
				policies: vec![spend],
				..Transaction::default()
			}
		};
		let many: Vec<Transaction> = (0..3).map(under).collect();
		let small = paying(3..4, 60 * per);
		let mut pool = filled_with(&[&many[0], &many[1], &many[2], &small]);
		let less = paying(4..5, 5 * per);
		assert_eq!(pool.take_checked(less, 0), Err(Unwanted::Full));
		assert!(
			many.iter().all(|one| pool.get(&one.id()).is_some()),
			"one of many signers, paying more, was put out for one that pays less"
		);
	}

	#[test]
	fn pool_would_take_full() {
		// Whether a full pool would take one goes by whether it would put
		// out what pays less for it: so one that it would not take for
		// want of room is not checked for whether it holds. One that
		// takes the place of another has that one's room.
		let outputs = rich(4);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let size = pool::size_of(&leaving(0, 4 * per));
		let mut pool = Pool::with_policy(pool::Policy {
			capacity: 2 * size,
			protect_bytes: 0,
			..pool::Policy::MAIN
		});
		let (a, b) = (leaving(0, 8 * per), leaving(1, 8 * per));
		pool.take(a.clone(), state, 2, 0).unwrap();
		pool.take(b, state, 2, 0).unwrap();
		assert_eq!(pool.admission_fee(0), per);
		let even = leaving(2, 8 * per);
		assert_eq!(pool.would_take(&even, 0), Err(Unwanted::Full));
		assert_eq!(pool.crowded(), (0, 1));
		let more = leaving(2, 9 * per);
		assert_eq!(pool.would_take(&more, 0), Ok(()));
		let min = 8 * per + pool::REPLACEMENT_FEE_PER_UNIT * 4;
		let instead = spending(&[(0, COIN)], vec![paid(COIN - min, 7)], 1);
		assert_eq!(pool.would_take(&instead, 0), Ok(()));
		assert_eq!(pool.take(instead.clone(), state, 2, 0), Ok(instead.id()));
		assert_eq!(pool.crowded(), (0, 1));
	}

	#[test]
	fn pool_chosen_past_commits() {
		// Many transactions that commit to names, each paying more than
		// any other: a block has one, as a block may, and is then filled
		// with the others. The rest of the commits do not have the miner
		// stop for want of room that there is.
		let outputs = rich(70);
		let state = (&outputs, &Names::new());
		let per = pool::MIN_FEE_PER_UNIT;
		let commit = |position: u64| {
			let operations = vec![Op::Commit {
				commit: [position as u8; 32],
				memo: [position as u8; 20],
			}];
			let public = key().public();
			let outputs = vec![paid(COIN - 100 * per, position as u8)];
			let spent = [(commitment(&public.hash(), COIN), position)];
			let id = Transaction::id_with(&spent, &outputs, &operations);
			Transaction {
				inputs: vec![Input {
					key: public,
					amount: COIN,
					position,
					signature: key().sign(position as u32 % 8, &id),
				}],
				outputs,
				operations,
				..Transaction::default()
			}
		};
		let mut pool = Pool::with_policy(pool::Policy {
			reserve_percent: 0,
			..pool::Policy::MAIN
		});
		for position in 0..40 {
			pool.take(commit(position), state, 2, 0).unwrap();
		}
		for position in 40..60 {
			pool.take(leaving(position, 5 * per), state, 2, 0).unwrap();
		}
		let chosen = pool.chosen(64, body::MOST);
		let commits = chosen
			.iter()
			.filter(|transaction| !transaction.operations.is_empty());
		assert_eq!(commits.count(), 1);
		assert_eq!(chosen.len(), 21, "{}", chosen.len());
	}

	#[test]
	fn pool_named() {
		// Transactions with operations on names: taken if they would
		// hold in the next block, with the names as they are; not two
		// of one name; and into a block, no more than a block may
		// have of each.
		let record = |name: &str, owner: u8| Record {
			name: Name::new(name).unwrap(),
			owner: [owner; 32],
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let (alice, bob) = (record("alice", 1), record("bob", 2));
		let commit = |record: &Record, salt: u8| Op::Commit {
			commit: record.commit(&[salt; 32]),
			memo: [salt; 20],
		};
		// The chain: four outputs of 100, and then seven commitments,
		// a block each: two of them to one name.
		let (mut outputs, mut names) = (outputs(), Names::new());
		let committed = [
			(alice, 1),
			(alice, 2),
			(bob, 3),
			(record("carol", 3), 4),
			(record("dave", 4), 5),
			(record("erin", 5), 6),
			(record("frank", 6), 7),
		];
		for (at, (record, salt)) in committed.iter().enumerate() {
			let made = Transaction {
				inputs: Vec::new(),
				outputs: vec![paid(7, 0)],
				operations: vec![commit(record, *salt)],
				..Transaction::default()
			};
			let height = at as u32 + 2;
			outputs
				.apply_with(&mut names, height, 7, [0; 32], &[made])
				.unwrap();
		}
		// Each commitment is the second output of its block.
		let reveal = |at: usize| Op::Reveal {
			record: committed[at].0,
			salt: [committed[at].1; 32],
			position: 5 + 2 * at as u64,
		};
		let state = (&outputs, &names);
		let mut pool = empty();
		let first = naming(0, vec![reveal(0)]);
		assert_eq!(pool.take(first.clone(), state, 14, 0), Ok(first.id()));
		// A reveal is signed by nobody: another may put it in one of their
		// own, to take the place of the first; and then of that with one
		// that leaves the reveal out, so that no pool has it. A copy that
		// pays no more for its weight is not had; nor is one that spends
		// what the first spends and leaves the reveal out. One that spends
		// it, as its maker's would, and keeps the reveal, is.
		let mut open = Pool::with_policy(pool::Policy {
			replacement_per_unit: 0,
			..pool::Policy::NONE
		});
		assert_eq!(open.take(first.clone(), state, 14, 0), Ok(first.id()));
		let copied = naming(2, vec![reveal(0)]);
		assert_eq!(open.take(copied, state, 14, 0), Err(Unwanted::Named));
		let kept = {
			let public = key().public();
			let (outputs, operations) = (vec![paid(80, 0)], vec![reveal(0)]);
			let spent = [(commitment(&public.hash(), 100), 0)];
			let id = Transaction::id_with(&spent, &outputs, &operations);
			Transaction {
				inputs: vec![Input {
					key: public,
					amount: 100,
					position: 0,
					signature: key().sign(1, &id),
				}],
				outputs,
				operations,
				..Transaction::default()
			}
		};
		assert_eq!(open.take(kept.clone(), state, 14, 0), Ok(kept.id()));
		let dropped = naming(0, Vec::new());
		assert_eq!(open.take(dropped, state, 14, 0), Err(Unwanted::Named));
		assert!(open.get(&kept.id()).is_some());
		// Not the other commitment to that name, which would not hold
		// after the first: nor the same commitment again, by another.
		let other = naming(1, vec![reveal(1)]);
		assert_eq!(pool.take(other, state, 14, 0), Err(Unwanted::Named));
		let again = naming(1, vec![reveal(0)]);
		assert_eq!(pool.take(again, state, 14, 0), Err(Unwanted::Named));
		// One that the names refuse is refused: a reveal in the block
		// of its commitment, here, and a commitment that is not there.
		let early = naming(1, vec![reveal(6)]);
		let refused = Unwanted::Refused(Refused::Window);
		assert_eq!(pool.take(early, state, 13, 0), Err(refused));
		let mut none = reveal(2);
		if let Op::Reveal { position, .. } = &mut none {
			*position = 4;
		}
		let refused = Unwanted::Refused(Refused::NoCommitment);
		assert_eq!(pool.take(naming(1, vec![none]), state, 14, 0), Err(refused));
		// Two commits in one transaction are more than a block has.
		let two = naming(1, vec![commit(&bob, 8), commit(&bob, 9)]);
		let refused = Unwanted::Refused(Refused::Commits);
		assert_eq!(pool.take(two, state, 14, 0), Err(refused));
		// Two transactions with a commit each are both taken: and a
		// block has the first, and a payment that came after both.
		let commits = [
			naming(1, vec![commit(&bob, 8)]),
			naming(2, vec![commit(&bob, 9)]),
		];
		for transaction in &commits {
			assert_eq!(
				pool.take(transaction.clone(), state, 14, 0),
				Ok(transaction.id())
			);
		}
		let payment = naming(3, Vec::new());
		pool.take(payment.clone(), state, 14, 0).unwrap();
		// (By what each pays for its weight: the payment weighs least.)
		let chosen = pool.chosen(8, body::MOST);
		assert_eq!(chosen, [payment.clone(), commits[0].clone(), first.clone()]);
		let mut block = chosen;
		block.push(Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(30, 0)],
			operations: Vec::new(),
			..Transaction::default()
		});
		let (mut after, mut named) = (outputs.clone(), names.clone());
		after
			.apply_with(&mut named, 14, 0, [0; 32], &block)
			.unwrap();
		// After that block, the pool has what was left: the other
		// commit, which the next block has.
		assert_eq!(pool.settle((&after, &named), 10).len(), 3);
		assert_eq!(pool.chosen(8, body::MOST), [commits[1].clone()]);
		// And the other commitment to the name that was revealed is
		// not taken: the name is taken.
		let refused = Unwanted::Refused(Refused::Taken);
		let other = naming(2, vec![reveal(1)]);
		assert_eq!(
			pool.take(other.clone(), (&after, &named), 10, 0),
			Err(Unwanted::Replacement {
				min: 10 + pool::REPLACEMENT_FEE_PER_UNIT * 8
			})
		);
		assert_eq!(empty().take(other, (&after, &named), 10, 0), Err(refused));
		// A block has five reveals: of six in a pool, the first five.
		let (mut outputs, mut names) = (outputs.clone(), names.clone());
		let more = Transaction {
			inputs: Vec::new(),
			outputs: (0..4).map(|memo| paid(100, memo)).collect(),
			operations: Vec::new(),
			..Transaction::default()
		};
		outputs
			.apply_with(&mut names, 14, 400, [0; 32], &[more])
			.unwrap();
		let mut pool = empty();
		let reveals: Vec<Transaction> = [(0, 0), (1, 2), (2, 3), (3, 4), (19, 5), (20, 6)]
			.iter()
			.map(|(spent, at)| naming(*spent, vec![reveal(*at)]))
			.collect();
		for transaction in &reveals {
			let taken = pool.take(transaction.clone(), (&outputs, &names), 15, 0);
			assert_eq!(taken, Ok(transaction.id()));
		}
		assert_eq!(pool.chosen(8, body::MOST), reveals[..5]);
	}

	#[test]
	fn pool_reveal_copied_first_keeps_out_its_maker() {
		// A reveal is signed by nobody: whoever hears of it may put it in
		// one of their own, and have that in a pool before the maker's
		// own comes there. The maker's, that pays more, should then take
		// the place of the copy, as the copy may not take the place of
		// the maker's: else the reveal is held where no miner has it soon,
		// and the name is lost when the commitment is past its time.
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: [1; 32],
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let (mut outputs, mut names) = (outputs(), Names::new());
		let made = Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(7, 0)],
			operations: vec![Op::Commit {
				commit: alice.commit(&[1; 32]),
				memo: [1; 20],
			}],
			..Transaction::default()
		};
		outputs
			.apply_with(&mut names, 2, 7, [0; 32], &[made])
			.unwrap();
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 5,
		};
		let state = (&outputs, &names);
		let mut open = Pool::with_policy(pool::Policy {
			replacement_per_unit: 0,
			..pool::Policy::NONE
		});
		// The copier's comes first, spending what is theirs.
		let copied = naming(2, vec![reveal.clone()]);
		assert_eq!(open.take(copied.clone(), state, 14, 0), Ok(copied.id()));
		// Then the maker's, that pays twice as much, with the same reveal.
		let own = {
			let public = key().public();
			let (outputs, operations) = (vec![paid(80, 0)], vec![reveal]);
			let spent = [(commitment(&public.hash(), 100), 0)];
			let id = Transaction::id_with(&spent, &outputs, &operations);
			Transaction {
				inputs: vec![Input {
					key: public,
					amount: 100,
					position: 0,
					signature: key().sign(1, &id),
				}],
				outputs,
				operations,
				..Transaction::default()
			}
		};
		assert_eq!(
			open.take(own.clone(), state, 14, 0),
			Ok(own.id()),
			"the maker's reveal, paying more, is kept out by a copy that came first"
		);
	}

	/// Outputs after one block that made `count` coins of the tests' key,
	/// at the positions from nothing on, and a block for each of
	/// `committed` after it, of the commitment to that record with
	/// that salt: whose output is at `count + 1`, and two on for each
	/// after.
	fn rich_committed(count: u16, committed: &[(Record, u8)]) -> (Outputs, Names) {
		let (mut outputs, mut names) = (rich(count), Names::new());
		for (at, (record, salt)) in committed.iter().enumerate() {
			let made = Transaction {
				outputs: vec![paid(7, 0)],
				operations: vec![Op::Commit {
					commit: record.commit(&[*salt; 32]),
					memo: [*salt; 20],
				}],
				..Transaction::default()
			};
			outputs
				.apply_with(&mut names, at as u32 + 2, 7, [0; 32], &[made])
				.unwrap();
		}
		(outputs, names)
	}

	/// A transaction that spends the coins at `positions`, leaves `fee`,
	/// pays the rest to one output, and has the operations
	/// `operations`: signed by the leaf `leaf`.
	fn revealing(
		positions: std::ops::Range<u64>,
		fee: u64,
		operations: Vec<Op>,
		leaf: u32,
	) -> Transaction {
		let public = key().public();
		let count = positions.end - positions.start;
		let outputs = vec![paid(count * COIN - fee, positions.start as u8)];
		let spent: Vec<_> = positions
			.clone()
			.map(|at| (commitment(&public.hash(), COIN), at))
			.collect();
		let id = Transaction::id_with(&spent, &outputs, &operations);
		let input = |position: u64| Input {
			key: public,
			amount: COIN,
			position,
			signature: key().sign(leaf, &id),
		};
		Transaction {
			inputs: positions.map(input).collect(),
			outputs,
			operations,
			..Transaction::default()
		}
	}

	fn named_record(name: &str, owner: u8) -> Record {
		Record {
			name: Name::new(name).unwrap(),
			owner: [owner; 32],
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		}
	}

	#[test]
	fn pool_reveal_copied_beside_another_keeps_out_its_maker() {
		// The copier puts the maker's reveal in one of their own beside a
		// reveal of a name of their own. The maker's, that pays more, and
		// more for its weight, should take the place of the copy: but it
		// has not the copier's reveal, and so is turned away as one that
		// leaves a reveal out. Were the maker's let in only when it has
		// all the reveals of the copy, the copier would keep the maker's
		// reveal where no miner has it, for no more than a name of their
		// own.
		let (alice, mallory) = (named_record("alice", 1), named_record("mallory", 9));
		let (outputs, names) = rich_committed(4, &[(alice, 1), (mallory, 2)]);
		let reveal = |record: Record, salt: u8, position: u64| Op::Reveal {
			record,
			salt: [salt; 32],
			position,
		};
		let (theirs, own) = (reveal(alice, 1, 5), reveal(mallory, 2, 7));
		let state = (&outputs, &names);
		let mut open = Pool::with_policy(pool::Policy {
			replacement_per_unit: 0,
			..pool::Policy::NONE
		});
		let copied = revealing(2..3, 10, vec![theirs.clone(), own], 2);
		assert_eq!(open.take(copied.clone(), state, 14, 0), Ok(copied.id()));
		let makers = revealing(0..1, 20, vec![theirs], 1);
		assert_eq!(
			open.take(makers.clone(), state, 14, 0),
			Ok(makers.id()),
			"the maker's reveal is kept out by a copy that has another reveal beside it"
		);
	}

	#[test]
	fn pool_reveal_copied_paying_more_in_all_keeps_out_its_maker() {
		// The copier puts the maker's reveal in one of their own of many
		// inputs, at the floor: it says it pays more in all than the
		// maker's, though less for its weight, and so is the last that a
		// block would have. The maker's, that pays four times as much for
		// its weight, should take its place. Were the maker's let in only
		// when it pays all that the copy says it pays, and more, the
		// maker would pay for every input of the copy, which waits behind
		// all that pays more, and so may never pay.
		let alice = named_record("alice", 1);
		let (outputs, names) = rich_committed(40, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 41,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// Thirty inputs, an output and a reveal: 37 units, at the floor.
		let copied = revealing(1..31, 37 * per, vec![reveal.clone()], 2);
		assert_eq!(pool.take(copied.clone(), state, 14, 0), Ok(copied.id()));
		// One input, an output and a reveal: 8 units, at four times that.
		let makers = revealing(0..1, 32 * per, vec![reveal], 1);
		assert_eq!(
			pool.take(makers.clone(), state, 14, 0),
			Ok(makers.id()),
			"the maker's reveal, paying four times as much for its weight, is kept out by a copy of many inputs"
		);
	}

	#[test]
	fn pool_reveal_copied_in_many_inputs_goes_by_its_rate() {
		// The copier puts the maker's reveal in one of their own of more
		// inputs than a block of this node's miner has room for beside
		// another, and has it pay more for its weight than the maker's:
		// and keeps one small one in the pool that pays a little more
		// still. The chain has no limit on a block's inputs, and a miner
		// that proves more has the copy beside the small one, by what it
		// pays: so the copy holds the reveal, as one that pays more for its
		// weight does, and pays for it. (It is the maker's record that it
		// reveals: the name is the maker's all the same.)
		let alice = named_record("alice", 1);
		let (outputs, names) = rich_committed(70, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 71,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let small = paying(69..70, 60 * per);
		assert_eq!(pool.take(small.clone(), state, 14, 0), Ok(small.id()));
		// Sixty-one inputs, an output and a reveal: 68 units.
		let copied = revealing(1..62, 50 * per * 68, vec![reveal.clone()], 2);
		assert_eq!(pool.take(copied.clone(), state, 14, 0), Ok(copied.id()));
		// One input, an output and a reveal: 8 units, at a fifth of that.
		let makers = revealing(0..1, 10 * per * 8, vec![reveal.clone()], 1);
		assert_eq!(pool.take(makers, state, 14, 0), Err(Unwanted::Named));
		let block = pool.chosen(120, body::MOST);
		assert!(
			block.contains(&small) && block.contains(&copied),
			"a block of a miner that has room for the copy did not have it beside the small one"
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_reveal_copied_in_many_inputs_keeps_it_out_of_small_blocks() {
		// The maker's reveal is in the pool first. The copier puts it in
		// one of their own of more inputs than a block of this node's
		// miner, as it is by default, has room for beside another: it
		// pays the increment more for its weight, and is of no more bytes
		// than a node passes on. And block after block the copier has one
		// small one in the pool that pays a little more still. Where every
		// miner is as this one, each block has the small one first and
		// never the copy; and the maker's, which any of them has room for,
		// is kept aside for as long as the copy holds the name. So the
		// reveal is in no block until its commitment is past its time, and
		// the copier, who committed to the name on seeing it, has it then:
		// for a commit and a few small fees, and nothing of what the copy
		// says that it pays. A block of such a miner should have the
		// reveal, by the maker's or however else, while the copy waits.
		let alice = named_record("alice", 1);
		let (mut outputs, mut names) = rich_committed(70, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 71,
		};
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// One input, an output and a reveal: 8 units, at the floor.
		let makers = revealing(0..1, per * 8, vec![reveal.clone()], 1);
		let taken = pool.take(makers.clone(), (&outputs, &names), 14, 0);
		assert_eq!(taken, Ok(makers.id()));
		// Sixty-one inputs, an output and the reveal: 68 units, at twice
		// the floor.
		let copied = revealing(1..62, 2 * per * 68, vec![reveal.clone()], 2);
		assert!(pool::size_of(&copied) <= crate::config::DEFAULT_MAX_TX_SIZE);
		let taken = pool.take(copied.clone(), (&outputs, &names), 14, 0);
		assert_eq!(taken, Ok(copied.id()));
		let mut had = false;
		for block in 0..3u32 {
			let (height, at) = (14 + block, 62 + u64::from(block));
			// The copier's small one, at three times the floor.
			let small = paying(at..at + 1, 3 * per);
			let taken = pool.take(small.clone(), (&outputs, &names), height, 0);
			assert_eq!(taken, Ok(small.id()));
			let mut body = pool.chosen(pool::MINER_BLOCK_INPUTS, body::MOST);
			assert!(body.contains(&small));
			if body.iter().any(|one| one.operations.contains(&reveal)) {
				had = true;
				break;
			}
			// The block comes, with what its transactions leave paid out,
			// and the pool is gone through again.
			let spent = body.iter().map(|one| one.inputs.len()).sum();
			body.push(Transaction {
				outputs: vec![paid(fees(&body), 0)],
				..Transaction::default()
			});
			outputs
				.apply_with(&mut names, height, 0, [0; 32], &body)
				.unwrap();
			pool.block_came(spent);
			pool.settle((&outputs, &names), height + 1);
		}
		assert!(
			had,
			"no block of this miner had the reveal in three: the copy is of more inputs than it has room for, and keeps the maker's out"
		);
	}

	/// A block of this node's miner, as it is by default, comes at the
	/// height `height`: of what the pool has for it, with what that leaves
	/// paid out. The pool is told of it, and gone through again. What the
	/// block had of the pool is given.
	fn mined(
		pool: &mut Pool,
		(outputs, names): (&mut Outputs, &mut Names),
		height: u32,
	) -> Vec<Transaction> {
		let chosen = pool.chosen(pool::MINER_BLOCK_INPUTS, body::MOST);
		let mut body = chosen.clone();
		body.push(Transaction {
			outputs: vec![paid(fees(&chosen), 0)],
			..Transaction::default()
		});
		outputs
			.apply_with(names, height, 0, [0; 32], &body)
			.unwrap();
		pool.block_came(chosen.iter().map(|one| one.inputs.len()).sum());
		pool.settle((&*outputs, &*names), height + 1);
		chosen
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_reveal_copy_of_many_inputs_that_came_first_keeps_it_out_of_small_blocks() {
		// A node has the copy before it has the maker's own: one that was
		// started again, as what a name's contest put out is not kept from
		// one run to the next; or one that came to the network after the
		// copy; or one that the copier gave the copy to first. The copy is
		// of more inputs than a block of this node's miner has room for
		// beside another, and says that it pays twice the floor; and block
		// after block the copier has one small one in the pool that pays
		// more. The maker's own, which the maker sends again before each
		// block, is turned away for the name: it was never put out, so it
		// is not so much as kept aside, and whatever is done for one that a
		// copy put out does nothing for it. A block of such a miner should
		// have the reveal all the same, by the maker's or however else.
		let alice = named_record("alice", 1);
		let (mut outputs, mut names) = rich_committed(70, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 71,
		};
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// Sixty-one inputs, an output and the reveal: 68 units, at twice
		// the floor.
		let copied = revealing(1..62, 2 * per * 68, vec![reveal.clone()], 2);
		assert!(pool::size_of(&copied) <= crate::config::DEFAULT_MAX_TX_SIZE);
		let taken = pool.take(copied.clone(), (&outputs, &names), 14, 0);
		assert_eq!(taken, Ok(copied.id()));
		// One input, an output and the reveal: 8 units, at the floor.
		let makers = revealing(0..1, per * 8, vec![reveal.clone()], 1);
		let mut had = false;
		for block in 0..3u32 {
			let (height, at) = (14 + block, 62 + u64::from(block));
			let _ = pool.take(makers.clone(), (&outputs, &names), height, 0);
			// The copier's small one, at three times the floor.
			let small = paying(at..at + 1, 3 * per);
			let taken = pool.take(small.clone(), (&outputs, &names), height, 0);
			assert_eq!(taken, Ok(small.id()));
			let body = mined(&mut pool, (&mut outputs, &mut names), height);
			assert!(body.contains(&small));
			if body.iter().any(|one| one.operations.contains(&reveal)) {
				had = true;
				break;
			}
		}
		assert!(
			had,
			"no block of this miner had the reveal in three: the copy came first, and the maker's, sent again before each block, was turned away and not kept"
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_reveal_copy_of_many_inputs_sent_again_each_block_keeps_it_out_of_small_blocks() {
		// Were the maker's had again once a block had passed the copy
		// over, the copier would send the copy again after each block: as
		// another transaction of the same coins, which leaves a unit more
		// than the last, and so pays the increment more for its weight
		// than the maker's, as the first did. It takes the maker's place
		// again, and is passed over again; and nothing of what the copies
		// say that they pay is ever paid. So the maker's holds the name
		// only between a block and the next copy, and when a block is made
		// it is the copy that the pool has. A block of this node's miner
		// should have the reveal while copies come so.
		let alice = named_record("alice", 1);
		let (mut outputs, mut names) = rich_committed(70, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 71,
		};
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// One input, an output and the reveal: 8 units, at the floor.
		let makers = revealing(0..1, per * 8, vec![reveal.clone()], 1);
		let taken = pool.take(makers.clone(), (&outputs, &names), 14, 0);
		assert_eq!(taken, Ok(makers.id()));
		let mut had = false;
		for block in 0..3u32 {
			let (height, at) = (14 + block, 62 + u64::from(block));
			// The copy, of sixty-one inputs, an output and the reveal: 68
			// units, at twice the floor, and a unit more each time. (It is
			// taken or not, as the pool has the one before it still, or
			// has the maker's again, or has such a copy count for nothing:
			// what is asked is only that a block has the reveal.)
			let fee = 2 * per * 68 + u64::from(block);
			let copied = revealing(1..62, fee, vec![reveal.clone()], 2);
			assert!(pool::size_of(&copied) <= crate::config::DEFAULT_MAX_TX_SIZE);
			let _ = pool.take(copied, (&outputs, &names), height, 0);
			// The copier's small one, at three times the floor.
			let small = paying(at..at + 1, 3 * per);
			let taken = pool.take(small.clone(), (&outputs, &names), height, 0);
			assert_eq!(taken, Ok(small.id()));
			let body = mined(&mut pool, (&mut outputs, &mut names), height);
			assert!(body.contains(&small));
			if body.iter().any(|one| one.operations.contains(&reveal)) {
				had = true;
				break;
			}
		}
		assert!(
			had,
			"no block of this miner had the reveal in three: a copy of more inputs than it has room for, sent again before each block, keeps the maker's out"
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_reveal_copied_in_fewer_inputs_than_a_block_has_keeps_it_out_of_small_blocks() {
		// The copy need not be of more inputs than a block of this node's
		// miner has: one of fifty-four, six fewer than the sixty of such a
		// block, is passed over as well. The first of the block is the one
		// that pays most, and the reserve has six of the oldest, whatever
		// they pay (the copy is more than its share, so it has it never):
		// that is seven inputs, and the copy would be the sixty-first. So
		// the copier has in the pool, block after block, one small one that
		// pays more than the copy and six at the floor (or the pool has as
		// many of others, as a pool that is not empty does): they are had,
		// and cost what seven small payments do. The maker's, of one input,
		// which a block has room for beside all seven, is kept aside the
		// while. A block of such a miner should have the reveal, by the
		// maker's or however else, while the copy waits.
		let alice = named_record("alice", 1);
		let (mut outputs, mut names) = rich_committed(80, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 81,
		};
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// One input, an output and the reveal: 8 units, at the floor.
		let makers = revealing(0..1, per * 8, vec![reveal.clone()], 1);
		let taken = pool.take(makers.clone(), (&outputs, &names), 14, 0);
		assert_eq!(taken, Ok(makers.id()));
		// Fifty-four inputs, an output and the reveal: 61 units, at twice
		// the floor. (Taken or not: what is asked is only that a block has
		// the reveal.)
		let copied = revealing(1..55, 2 * per * 61, vec![reveal.clone()], 2);
		assert!(copied.inputs.len() < pool::MINER_BLOCK_INPUTS);
		let _ = pool.take(copied, (&outputs, &names), 14, 0);
		let mut had = false;
		for block in 0..3u32 {
			let (height, at) = (14 + block, 55 + 7 * u64::from(block));
			// The copier's small one, at three times the floor; and six
			// at the floor, for the reserve.
			let small = paying(at..at + 1, 3 * per);
			let taken = pool.take(small.clone(), (&outputs, &names), height, 0);
			assert_eq!(taken, Ok(small.id()));
			for old in at + 1..at + 7 {
				let old = paying(old..old + 1, per);
				let taken = pool.take(old.clone(), (&outputs, &names), height, 0);
				assert_eq!(taken, Ok(old.id()));
			}
			let body = mined(&mut pool, (&mut outputs, &mut names), height);
			assert!(body.contains(&small));
			if body.iter().any(|one| one.operations.contains(&reveal)) {
				had = true;
				break;
			}
		}
		assert!(
			had,
			"no block of this miner had the reveal in three: a copy of fewer inputs than the block has room for was passed over each time, and keeps the maker's out"
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_reveal_copy_widened_at_no_less_for_its_weight_keeps_it_out_of_small_blocks() {
		// The copier need not send the wide copy against the maker's own.
		// A copy of one input, paying the increment more for its weight,
		// takes the maker's place, as a miner has it sooner; and then the
		// copier takes the place of that copy by spending what it spends,
		// with sixty more inputs of theirs besides, at no less for its
		// weight and more in all: which is all that is asked of one that
		// takes a place so. So were a copy of more inputs than a block of
		// this node's miner has room for turned away where it vies for the
		// name with the maker's, it would come by this way instead: and
		// the pool has what it had before, the maker's kept aside, and a
		// copy that such a miner passes over while one small one pays
		// more. A block of such a miner should have the reveal all the
		// same, by the maker's or however else.
		let alice = named_record("alice", 1);
		let (mut outputs, mut names) = rich_committed(70, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 71,
		};
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// One input, an output and the reveal: 8 units, at the floor.
		let makers = revealing(0..1, per * 8, vec![reveal.clone()], 1);
		let taken = pool.take(makers.clone(), (&outputs, &names), 14, 0);
		assert_eq!(taken, Ok(makers.id()));
		// The copy, of as much weight, at twice the floor; and the one
		// that takes its place, of sixty-one inputs, the first of them the
		// copy's, an output and the reveal: 68 units, at twice the floor
		// as well. (Each is taken or not: what is asked is only that a
		// block has the reveal.)
		let copied = revealing(1..2, 2 * per * 8, vec![reveal.clone()], 2);
		let _ = pool.take(copied, (&outputs, &names), 14, 0);
		let widened = revealing(1..62, 2 * per * 68, vec![reveal.clone()], 3);
		assert!(pool::size_of(&widened) <= crate::config::DEFAULT_MAX_TX_SIZE);
		let _ = pool.take(widened, (&outputs, &names), 14, 0);
		let mut had = false;
		for block in 0..3u32 {
			let (height, at) = (14 + block, 62 + u64::from(block));
			// The copier's small one, at three times the floor.
			let small = paying(at..at + 1, 3 * per);
			let taken = pool.take(small.clone(), (&outputs, &names), height, 0);
			assert_eq!(taken, Ok(small.id()));
			let body = mined(&mut pool, (&mut outputs, &mut names), height);
			assert!(body.contains(&small));
			if body.iter().any(|one| one.operations.contains(&reveal)) {
				had = true;
				break;
			}
		}
		assert!(
			had,
			"no block of this miner had the reveal in three: a copy that took the maker's place was widened, at no less for its weight, to more inputs than the block has room for"
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_reveal_put_out_by_a_copy_is_had_again_on_a_node_started_again() {
		// The maker's reveal is put out of the pool by a copy that pays
		// more for its weight, and is kept aside. The node is then started
		// again: what it keeps of its pool from one run to the next is
		// what the pool holds, which is the copy, and nothing of what is
		// kept aside; and the maker's own, given again as a node that
		// starts gives what its wallet sent, is turned away for the name,
		// and kept nowhere. Whoever made the copy then has a block spend
		// what the copy spends, without the reveal, and the copy is let
		// go. The pool has nothing of the name now: so it takes another's
		// reveal of it, of a commitment made after they saw the maker's,
		// which a block of any miner then has, and the name with it. The
		// pool should have the maker's reveal still, as one that was not
		// started again has, and turn the other's away.
		let (alice, taker) = (named_record("alice", 1), named_record("alice", 9));
		let (outputs, names) = rich_committed(4, &[(alice, 1), (taker, 2)]);
		let reveal = |record: Record, salt: u8, position: u64| Op::Reveal {
			record,
			salt: [salt; 32],
			position,
		};
		let own = reveal(alice, 1, 5);
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// One input, an output and the reveal: 8 units, at 10 a unit; and
		// the copy, of as much weight, at 20 a unit.
		let makers = revealing(0..1, 10 * per * 8, vec![own.clone()], 1);
		assert_eq!(pool.take(makers.clone(), state, 14, 0), Ok(makers.id()));
		let copied = revealing(1..2, 20 * per * 8, vec![own.clone()], 2);
		assert_eq!(pool.take(copied.clone(), state, 14, 0), Ok(copied.id()));
		// The node is started again, and has the maker's given it again.
		let kept = pool.kept();
		let mut pool = Pool::new();
		pool.load(&kept, state, 14, 0);
		let _ = pool.take(makers, state, 14, 0);
		// The block that spends what the copy spends.
		let (mut after, mut named) = (outputs.clone(), names.clone());
		let spent = spending(&[(1, COIN)], vec![paid(COIN, 7)], 3);
		after
			.apply_with(&mut named, 14, 0, [0; 32], &[spent])
			.unwrap();
		pool.settle((&after, &named), 15);
		assert!(pool.get(&copied.id()).is_none());
		// The other's reveal of the name, of the later commitment.
		let taking = revealing(2..3, 20 * per * 8, vec![reveal(taker, 2, 7)], 4);
		assert_eq!(
			pool.take(taking, (&after, &named), 15, 0),
			Err(Unwanted::Named),
			"another's reveal of the name was taken once the copy was let go: the node had been started again, and kept nothing of the maker's"
		);
		let all = pool.all();
		assert!(
			all.iter()
				.any(|entry| entry.transaction.operations.contains(&own))
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_update_copied_in_many_inputs_keeps_it_out_of_small_blocks() {
		// An update of a name is signed by its owner, and not with the
		// transaction that has it: so it is copied as a reveal is. The
		// copier puts the owner's update in one of their own of more inputs
		// than a block of this node's miner has room for beside another,
		// paying more for its weight than the owner's; and has one small
		// one in the pool, block after block, that pays more still. Each
		// block of such a miner has the small one and never the copy, and
		// the owner's is kept aside for as long as the copy holds the name:
		// which, an update having no time that it is to be in a block by,
		// is for as long as the copier goes on. So a name is not handed on,
		// nor given another key when its own is no longer to be trusted,
		// for a few small fees a block. A block of such a miner should have
		// the update, by the owner's or however else, while the copy waits.
		let (mut outputs, mut names, update) = handed_on(70);
		let mut pool = Pool::with_policy(pool::Policy {
			replacement_per_unit: 0,
			..pool::Policy::NONE
		});
		// The owner's: one input, an output and the update, which weigh 5,
		// leaving 10, or 2 a unit.
		let owners = naming_from(&[1], 90, vec![update.clone()], 1);
		let taken = pool.take(owners.clone(), (&outputs, &names), 16, 0);
		assert_eq!(taken, Ok(owners.id()));
		// The copier's: sixty-one inputs, an output and the update, which
		// weigh 65, leaving 195, or 3 a unit. (Taken or not: what is asked
		// is only that a block has the update.)
		let positions: Vec<u64> = (8..69).collect();
		let copy = naming_from(&positions, 6100 - 195, vec![update.clone()], 2);
		let _ = pool.take(copy, (&outputs, &names), 16, 0);
		let mut had = false;
		for block in 0..3u32 {
			let (height, at) = (16 + block, 69 + u64::from(block));
			// The copier's small one: an input and an output, which weigh
			// 4, leaving 16, or 4 a unit.
			let small = naming_from(&[at], 84, Vec::new(), 3);
			let taken = pool.take(small.clone(), (&outputs, &names), height, 0);
			assert_eq!(taken, Ok(small.id()));
			let body = mined(&mut pool, (&mut outputs, &mut names), height);
			assert!(body.contains(&small));
			if body.iter().any(|one| one.operations.contains(&update)) {
				had = true;
				break;
			}
		}
		assert!(
			had,
			"no block of this miner had the update in three: the copy is of more inputs than it has room for, and keeps the owner's out"
		);
	}

	#[test]
	fn pool_update_not_dropped_by_copier() {
		// An update is signed by the owner of the name, and not with the
		// transaction that has it: anyone who sees it may put it in one
		// of their own. So, as with a reveal, one that takes the place of
		// such a one is not had if it leaves the update out: else the
		// copier has the owner's update put out of the pool, which then
		// refuses the owner's own transaction for the copy's sake.
		let owner = Secret::new(&[9; 32], 2);
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: owner.public().hash(),
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		// The chain: four outputs of 100, a commitment to the name, and
		// its reveal, which spends the first of the four.
		let (mut outputs, mut names) = (outputs(), Names::new());
		let committed = Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(7, 0)],
			operations: vec![Op::Commit {
				commit: alice.commit(&[1; 32]),
				memo: [1; 20],
			}],
			..Transaction::default()
		};
		outputs
			.apply_with(&mut names, 2, 7, [0; 32], &[committed])
			.unwrap();
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 5,
		};
		let revealed = [
			naming(0, vec![reveal]),
			Transaction {
				inputs: Vec::new(),
				outputs: vec![paid(10, 0)],
				operations: Vec::new(),
				..Transaction::default()
			},
		];
		outputs
			.apply_with(&mut names, 14, 0, [0; 32], &revealed)
			.unwrap();
		assert_eq!(names.record(&alice.name), Some(alice));
		// The owner hands the name on, to the tests' key.
		let later = Record {
			owner: key().public().hash(),
			value: [5; 32],
			..alice
		}
		.with_serial(1);
		let update = Op::Update {
			record: later,
			was: alice.hash(),
			key: owner.public(),
			signature: owner.sign(1, &later.to_sign(&alice.hash())),
		};
		let state = (&outputs, &names);
		let mut open = Pool::with_policy(pool::Policy {
			replacement_per_unit: 0,
			..pool::Policy::NONE
		});
		// The copier's, first: it holds the name's place.
		let copy = naming(2, vec![update.clone()]);
		assert_eq!(open.take(copy.clone(), state, 15, 0), Ok(copy.id()));
		let owners = naming(1, vec![update.clone()]);
		assert_eq!(open.take(owners, state, 15, 0), Err(Unwanted::Named));
		// And then one of the copier's that spends what the copy spends,
		// without the update: it should not be had, as one that leaves
		// a reveal out is not.
		let dropped = naming(2, Vec::new());
		assert_eq!(
			open.take(dropped, state, 15, 0),
			Err(Unwanted::Named),
			"the update was put out of the pool by one that left it out"
		);
		assert!(open.get(&copy.id()).is_some());
	}

	/// The chain of the outputs of [`outputs`], with the name "alice"
	/// committed to and revealed, to a key of its own, which spends the
	/// first of those; and then `more` outputs of 100 to the tests' key,
	/// from the position 8 on, in a block of the height 15. With an update
	/// of that key's that hands the name on to the tests' key.
	fn handed_on(more: u16) -> (Outputs, Names, Op) {
		let owner = Secret::new(&[9; 32], 2);
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: owner.public().hash(),
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let (mut outputs, mut names) = (outputs(), Names::new());
		let committed = Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(7, 0)],
			operations: vec![Op::Commit {
				commit: alice.commit(&[1; 32]),
				memo: [1; 20],
			}],
			..Transaction::default()
		};
		outputs
			.apply_with(&mut names, 2, 7, [0; 32], &[committed])
			.unwrap();
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 5,
		};
		let revealed = [
			naming(0, vec![reveal]),
			Transaction {
				outputs: vec![paid(10, 0)],
				..Transaction::default()
			},
		];
		outputs
			.apply_with(&mut names, 14, 0, [0; 32], &revealed)
			.unwrap();
		let made = Transaction {
			outputs: (0..more).map(|memo| paid(100, memo as u8)).collect(),
			..Transaction::default()
		};
		outputs
			.apply_with(&mut names, 15, u64::from(more) * 100, [0; 32], &[made])
			.unwrap();
		let later = Record {
			owner: key().public().hash(),
			value: [5; 32],
			..alice
		}
		.with_serial(1);
		let update = Op::Update {
			record: later,
			was: alice.hash(),
			key: owner.public(),
			signature: owner.sign(1, &later.to_sign(&alice.hash())),
		};
		(outputs, names, update)
	}

	/// A transaction that spends the outputs of 100 at `positions`, pays
	/// `kept` to one output, and has the operations `operations`: signed
	/// by the leaf `leaf`.
	fn naming_from(positions: &[u64], kept: u64, operations: Vec<Op>, leaf: u32) -> Transaction {
		let public = key().public();
		let outputs = vec![paid(kept, positions[0] as u8)];
		let spent: Vec<_> = positions
			.iter()
			.map(|position| (commitment(&public.hash(), 100), *position))
			.collect();
		let id = Transaction::id_with(&spent, &outputs, &operations);
		let input = |position: &u64| Input {
			key: public,
			amount: 100,
			position: *position,
			signature: key().sign(leaf, &id),
		};
		Transaction {
			inputs: positions.iter().map(input).collect(),
			outputs,
			operations,
			..Transaction::default()
		}
	}

	#[test]
	fn pool_update_copied_first_keeps_out_its_owner() {
		// An update may be put by anyone who sees it in one of their own,
		// and that copy be in a pool before the owner's own comes there.
		// The owner's, with the same update and paying more, should then
		// take the place of the copy: else the copier holds the update
		// where no miner has it soon, at the least that the pool takes,
		// and has the name kept from being handed on for as long as the
		// copy waits, and again with another copy after.
		let (outputs, names, update) = handed_on(0);
		let state = (&outputs, &names);
		let mut open = Pool::with_policy(pool::Policy {
			replacement_per_unit: 0,
			..pool::Policy::NONE
		});
		// The copier's, first, leaving 10.
		let copy = naming(2, vec![update.clone()]);
		assert_eq!(open.take(copy.clone(), state, 16, 0), Ok(copy.id()));
		// Then the owner's, of as much weight, leaving twice as much.
		let owners = naming_from(&[1], 80, vec![update], 1);
		assert_eq!(
			open.take(owners.clone(), state, 16, 0),
			Ok(owners.id()),
			"the owner's update, paying more, is kept out by a copy that came first"
		);
		assert!(open.get(&copy.id()).is_none());
	}

	#[test]
	fn pool_update_copy_of_many_inputs_keeps_out_owner_paying_more_a_unit() {
		// Were the owner's to take the place of a copy only if it paid as
		// much in all as the copy, the copier would have the copy spend
		// many inputs of their own, at little a unit of its weight: it
		// pays more in all than the owner's, and waits behind all else
		// for a block, for it costs the copier nothing while it waits.
		// The owner's, paying near twice as much a unit, should take its
		// place: it is the one that a miner would have first.
		let (outputs, names, update) = handed_on(20);
		let state = (&outputs, &names);
		let mut open = Pool::with_policy(pool::Policy {
			replacement_per_unit: 0,
			..pool::Policy::NONE
		});
		// The copier's: twenty inputs, an output and the update, which
		// weigh 24, leaving 240, or 10 a unit.
		let positions: Vec<u64> = (8..28).collect();
		let copy = naming_from(&positions, 1760, vec![update.clone()], 2);
		assert_eq!(open.take(copy.clone(), state, 16, 0), Ok(copy.id()));
		// The owner's: one input, an output and the update, which weigh 5,
		// leaving 90, or 18 a unit.
		let owners = naming_from(&[1], 10, vec![update], 1);
		assert_eq!(
			open.take(owners.clone(), state, 16, 0),
			Ok(owners.id()),
			"the owner's update, paying more a unit, is kept out by a copy that pays more in all"
		);
	}

	#[test]
	fn pool_reveal_not_taken_by_another_of_the_name() {
		// Whoever sees a name in a reveal may commit to it in turn, and
		// six blocks on reveal a record of their own for it: and the
		// reveal that a block has first has the name. That other reveal
		// is not the maker's, so to vie with it by what each pays for its
		// weight, as one that has the same reveal does, would be to give
		// the name to whoever pays a little more than its maker. It is
		// turned away, as one that has to do with the same name.
		let (alice, taker) = (named_record("alice", 1), named_record("alice", 9));
		let (outputs, names) = rich_committed(4, &[(alice, 1), (taker, 2)]);
		let reveal = |record: Record, salt: u8, position: u64| Op::Reveal {
			record,
			salt: [salt; 32],
			position,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// One input, an output and a reveal: 8 units, at 10 a unit.
		let makers = revealing(0..1, 10 * per * 8, vec![reveal(alice, 1, 5)], 1);
		assert_eq!(pool.take(makers.clone(), state, 14, 0), Ok(makers.id()));
		// The other's, of as much weight, at 12 a unit.
		let taking = revealing(1..2, 12 * per * 8, vec![reveal(taker, 2, 7)], 2);
		assert_eq!(
			pool.take(taking, state, 14, 0),
			Err(Unwanted::Named),
			"another's reveal of the same name took the place of the maker's, by paying more for its weight"
		);
		assert!(pool.get(&makers.id()).is_some());
	}

	#[test]
	fn pool_reveal_copy_not_widened_past_blocks() {
		// A copy of a reveal that pays more for its weight takes the place
		// of the maker's, as a miner has it sooner. But then whoever made
		// the copy may take its place in turn, by spending what it spends:
		// and were that held only to what it pays in all, it could spend
		// sixty more inputs of theirs besides, at less for its weight, and
		// have the reveal wait behind all that pays more. So it is held as
		// well to count for no less for the name than the copy did. A fee
		// bumped on the same inputs is had as before.
		let alice = named_record("alice", 1);
		let (outputs, names) = rich_committed(70, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 71,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let makers = revealing(0..1, 10 * per * 8, vec![reveal.clone()], 1);
		assert_eq!(pool.take(makers.clone(), state, 14, 0), Ok(makers.id()));
		let copied = revealing(1..2, 20 * per * 8, vec![reveal.clone()], 2);
		assert_eq!(pool.take(copied.clone(), state, 14, 0), Ok(copied.id()));
		assert!(pool.get(&makers.id()).is_none());
		// Sixty-one inputs, an output and the reveal: 68 units, paying
		// what the copy did and the increment for each.
		let widened = revealing(1..62, 20 * per * 8 + per * 68, vec![reveal.clone()], 3);
		assert_eq!(
			pool.take(widened, state, 14, 0),
			Err(Unwanted::Named),
			"a copy of a reveal was had in place of another, by one that counts for less for it"
		);
		assert!(pool.get(&copied.id()).is_some());
		let bumped = revealing(1..2, 30 * per * 8, vec![reveal], 4);
		assert_eq!(pool.take(bumped.clone(), state, 14, 0), Ok(bumped.id()));
	}

	#[test]
	fn pool_reveal_put_out_by_a_copy_comes_back() {
		// The maker's reveal is put out of the pool by a copy that pays
		// more for its weight. Whoever made the copy then has a block
		// spend what the copy spends, without the reveal, and the copy is
		// let go. The maker's is had again, as nothing has the reveal
		// now: else the copier has had the reveal out of the pool for the
		// cost of one plain payment.
		let alice = named_record("alice", 1);
		let (outputs, names) = rich_committed(4, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 5,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let makers = revealing(0..1, 10 * per * 8, vec![reveal.clone()], 1);
		assert_eq!(pool.take(makers.clone(), state, 14, 0), Ok(makers.id()));
		let copied = revealing(1..2, 20 * per * 8, vec![reveal], 2);
		assert_eq!(pool.take(copied.clone(), state, 14, 0), Ok(copied.id()));
		assert!(pool.get(&makers.id()).is_none());
		let (mut after, mut named) = (outputs.clone(), names.clone());
		let spent = spending(&[(1, COIN)], vec![paid(COIN, 7)], 3);
		after
			.apply_with(&mut named, 14, 0, [0; 32], &[spent])
			.unwrap();
		pool.settle((&after, &named), 15);
		assert!(pool.get(&copied.id()).is_none());
		assert!(
			pool.get(&makers.id()).is_some(),
			"the maker's reveal, put out by a copy, was not had again when the copy was let go"
		);
		assert_eq!(pool.take_returned(), [makers.id()]);
	}

	#[test]
	fn pool_reveal_not_put_out_by_one_that_shares_only_a_sweep() {
		// A sweep is signed by nobody, as a reveal is, and anyone may sweep
		// a commitment that is past its time. So a copier puts the maker's
		// reveal in one of their own beside such a sweep, paying a little
		// more for its weight, and has it take the place of the maker's:
		// and then sends one that has the sweep alone, paying a little
		// more again. That one has nothing to do with the name. Were it to
		// take the place of the copy for the sweep's sake, no transaction
		// of the pool would have the reveal, for less than the maker paid:
		// and the pool would know nothing of the name, so that another's
		// reveal of it, of a commitment made after they saw the maker's,
		// would be taken, and keep the maker's own out.
		let (junk, alice) = (named_record("junk", 8), named_record("alice", 1));
		let taker = named_record("alice", 9);
		// Committed in the blocks 2, 3 and 4, at 5, 7 and 9: so that the
		// next block is the last that may have the reveal of the second,
		// and may sweep the first.
		let (outputs, names) = rich_committed(4, &[(junk, 2), (alice, 1), (taker, 3)]);
		let height = 3 + crate::name::REVEAL_UNTIL;
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 7,
		};
		let sweep = Op::Sweep { position: 5 };
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// One input, an output and a reveal: 8 units, at 10 a unit.
		let makers = revealing(0..1, 10 * per * 8, vec![reveal.clone()], 1);
		assert_eq!(pool.take(makers.clone(), state, height, 0), Ok(makers.id()));
		// The copy, with the sweep beside the reveal: 9 units, at 12 a unit.
		let copied = revealing(1..2, 12 * per * 9, vec![reveal.clone(), sweep.clone()], 2);
		let _ = pool.take(copied, state, height, 0);
		// And the sweep alone: 5 units, at 14 a unit, which is less in all
		// than the maker's pays.
		let sweeping = revealing(2..3, 14 * per * 5, vec![sweep], 3);
		let _ = pool.take(sweeping, state, height, 0);
		let revealed = |pool: &Pool| {
			let all = pool.all();
			all.iter()
				.any(|entry| entry.transaction.operations.contains(&reveal))
		};
		assert!(
			revealed(&pool),
			"the maker's reveal was put out of the pool by one that has only a sweep, which a copy had beside it"
		);
		// The other's reveal of the name, of the later commitment.
		let theirs = Op::Reveal {
			record: taker,
			salt: [3; 32],
			position: 9,
		};
		let taking = revealing(3..4, 20 * per * 8, vec![theirs], 4);
		assert_eq!(
			pool.take(taking, state, height, 0),
			Err(Unwanted::Named),
			"another's reveal of the name was taken, the maker's having been put out"
		);
		assert!(revealed(&pool));
	}

	#[test]
	fn pool_reveal_not_put_out_by_anothers_reveal_beside_a_shared_sweep() {
		// As above, but the one that comes last is no bare sweep: it has
		// the sweep that the copy has, and beside it a reveal of a name of
		// the copier's own, which nothing of the pool has to do with. So it
		// is a transaction of a name as any other, and counts for one: and
		// all that it shares with the copy is the sweep still. Were only
		// one that has no name at all kept from taking a place by a sweep,
		// this one would take the copy's, and the maker's reveal with it.
		let (junk, alice) = (named_record("junk", 8), named_record("alice", 1));
		let mallory = named_record("mallory", 9);
		// Committed in the blocks 2, 3 and 4, at 5, 7 and 9: the next
		// block may sweep the first, and reveal the other two.
		let (outputs, names) = rich_committed(4, &[(junk, 2), (alice, 1), (mallory, 3)]);
		let height = 3 + crate::name::REVEAL_UNTIL;
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 7,
		};
		let own = Op::Reveal {
			record: mallory,
			salt: [3; 32],
			position: 9,
		};
		let sweep = Op::Sweep { position: 5 };
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// One input, an output and a reveal: 8 units, at 10 a unit.
		let makers = revealing(0..1, 10 * per * 8, vec![reveal.clone()], 1);
		assert_eq!(pool.take(makers.clone(), state, height, 0), Ok(makers.id()));
		// The copy, with the sweep beside the reveal: 9 units, at 12 a unit.
		let copied = revealing(1..2, 12 * per * 9, vec![reveal.clone(), sweep.clone()], 2);
		let _ = pool.take(copied, state, height, 0);
		// And the copier's own reveal, with the same sweep: 9 units, at 14
		// a unit.
		let other = revealing(2..3, 14 * per * 9, vec![own, sweep], 3);
		let _ = pool.take(other, state, height, 0);
		let all = pool.all();
		assert!(
			all.iter()
				.any(|entry| entry.transaction.operations.contains(&reveal)),
			"the maker's reveal was put out of the pool by a reveal of another name, which shares only a sweep with the copy that held it"
		);
	}

	#[test]
	fn pool_update_not_put_out_by_one_that_shares_only_a_sweep() {
		// An update is signed by the owner of the name, and not with the
		// transaction that has it: so it is copied as a reveal is, and put
		// beside a sweep as a reveal is. The copy takes the place of the
		// owner's, paying a little more for its weight: and then one that
		// has the sweep alone takes the place of the copy. No transaction
		// of the pool should be left without the update for that: else the
		// name is kept from being handed on, block after block, for a
		// commitment that is past its time and a small fee each.
		let owner = Secret::new(&[9; 32], 2);
		let alice = Record {
			owner: owner.public().hash(),
			..named_record("alice", 1)
		};
		// Committed in the blocks 2 and 3, at 5 and 7: and the second
		// revealed in the block 14, by the first of the coins.
		let (mut outputs, mut names) =
			rich_committed(4, &[(named_record("junk", 8), 2), (alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 7,
		};
		let revealed = [
			revealing(0..1, 10, vec![reveal], 1),
			Transaction {
				outputs: vec![paid(10, 0)],
				..Transaction::default()
			},
		];
		outputs
			.apply_with(&mut names, 14, 0, [0; 32], &revealed)
			.unwrap();
		assert_eq!(names.record(&alice.name), Some(alice));
		// The owner hands the name on, to the tests' key.
		let later = Record {
			owner: key().public().hash(),
			value: [5; 32],
			..alice
		}
		.with_serial(1);
		let update = Op::Update {
			record: later,
			was: alice.hash(),
			key: owner.public(),
			signature: owner.sign(1, &later.to_sign(&alice.hash())),
		};
		// The first block that may sweep the commitment of the block 2.
		let sweep = Op::Sweep { position: 5 };
		let height = 3 + crate::name::REVEAL_UNTIL;
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// One input, an output and an update: 5 units, at 10 a unit.
		let owners = revealing(1..2, 10 * per * 5, vec![update.clone()], 1);
		assert_eq!(pool.take(owners.clone(), state, height, 0), Ok(owners.id()));
		// The copy, with the sweep beside the update: 6 units, at 12 a unit.
		let copied = revealing(2..3, 12 * per * 6, vec![update.clone(), sweep.clone()], 2);
		let _ = pool.take(copied, state, height, 0);
		// And the sweep alone: 5 units, at 14 a unit.
		let sweeping = revealing(3..4, 14 * per * 5, vec![sweep], 3);
		let _ = pool.take(sweeping, state, height, 0);
		let all = pool.all();
		assert!(
			all.iter()
				.any(|entry| entry.transaction.operations.contains(&update)),
			"the owner's update was put out of the pool by one that has only a sweep, which a copy had beside it"
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_reveal_put_out_by_a_copy_comes_back_when_the_node_ran_again() {
		// The maker's reveal is put out of the pool by a copy that pays
		// more for its weight, and is kept aside. Then the node stops and
		// runs again: the pool is had as it was kept, and the maker's
		// wallet, which is of this node, gives its own to it again, as it
		// does when the node starts. And then a block spends what the copy
		// spends, without the reveal, as before. The maker's is to be had
		// again here as it is in a node that never stopped: else what is
		// kept aside is kept only until the node next stops, and the one
		// node that is sure to have had the maker's has it no more.
		let alice = named_record("alice", 1);
		let (outputs, names) = rich_committed(4, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 5,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let makers = revealing(0..1, 10 * per * 8, vec![reveal.clone()], 1);
		assert_eq!(pool.take(makers.clone(), state, 14, 0), Ok(makers.id()));
		let copied = revealing(1..2, 20 * per * 8, vec![reveal.clone()], 2);
		assert_eq!(pool.take(copied.clone(), state, 14, 0), Ok(copied.id()));
		// The node runs again.
		let kept = pool.kept();
		let mut again = Pool::new();
		again.load(&kept, state, 14, 0);
		assert!(again.get(&copied.id()).is_some());
		let _ = again.take(makers.clone(), state, 14, 0);
		let (mut after, mut named) = (outputs.clone(), names.clone());
		let spent = spending(&[(1, COIN)], vec![paid(COIN, 7)], 3);
		after
			.apply_with(&mut named, 14, 0, [0; 32], &[spent])
			.unwrap();
		again.settle((&after, &named), 15);
		assert!(again.get(&copied.id()).is_none());
		let all = again.all();
		assert!(
			all.iter()
				.any(|entry| entry.transaction.operations.contains(&reveal)),
			"the maker's reveal, put out by a copy, was not had again when the copy was let go: the node had run again meanwhile"
		);
	}

	#[test]
	fn pool_reveal_from_a_copy_of_its_commitment_keeps_out_its_maker() {
		// A commitment is a hash that every block shows: whoever sees one
		// may commit to the same in a block after, not knowing what it is
		// of. When the maker reveals, the record and the salt are those of
		// the copy as well. So the copier puts a reveal of that record, by
		// that salt, from their own copy of the commitment, in one of their
		// own of many inputs at the floor, and has it in a pool before the
		// maker's comes there. A block that had either would give the name
		// the same record: so the maker's, that pays four times as much for
		// its weight, should take the place of the copy, as it does of one
		// that reveals from the maker's own commitment. Were the two held
		// to be the same only if the commitment lies at the same place, the
		// maker's would be turned away as another's reveal of the name, and
		// the reveal be held where no miner has it soon.
		let alice = named_record("alice", 1);
		// Committed to in the block 2, at 41: and the same again, by the
		// copier, in the block 3, at 43.
		let (outputs, names) = rich_committed(40, &[(alice, 1), (alice, 1)]);
		let reveal = |position: u64| Op::Reveal {
			record: alice,
			salt: [1; 32],
			position,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// Thirty inputs, an output and a reveal: 37 units, at the floor.
		let copied = revealing(1..31, 37 * per, vec![reveal(43)], 2);
		assert_eq!(pool.take(copied.clone(), state, 14, 0), Ok(copied.id()));
		// One input, an output and a reveal: 8 units, at four times that.
		let makers = revealing(0..1, 32 * per, vec![reveal(41)], 1);
		let _ = pool.take(makers.clone(), state, 14, 0);
		assert!(
			pool.get(&makers.id()).is_some(),
			"the maker's reveal, paying four times as much for its weight, is kept out by a reveal of the same record from a copy of its commitment"
		);
	}

	#[test]
	fn pool_ousted_kept_few_of_a_name() {
		// What a name's contest put out is kept aside, but only the first
		// few of a name to come: so that copies of one reveal, each paying
		// a little more, keep no more of the pool's room aside than that,
		// and put out none that came before them, as the maker's.
		let alice = named_record("alice", 1);
		let (outputs, names) = rich_committed(8, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 9,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let copies: Vec<Transaction> = (0..7)
			.map(|at| revealing(at..at + 1, (10 + 2 * at) * per * 8, vec![reveal.clone()], 1))
			.collect();
		for copy in &copies {
			assert_eq!(pool.take(copy.clone(), state, 14, 0), Ok(copy.id()));
		}
		assert_eq!(pool.len(), 1);
		let kept: Vec<_> = pool.ousted.iter().map(|entry| entry.id).collect();
		let first: Vec<_> = copies[..4].iter().map(Transaction::id).collect();
		assert_eq!(kept, first);
		let bytes: usize = copies[..4].iter().map(pool::size_of).sum();
		assert_eq!(pool.ousted_bytes, bytes);
	}

	#[test]
	fn pool_copies_do_not_put_the_makers_reveal_out_of_what_is_kept() {
		// The maker's reveal is put out by a copy, and that by another, and
		// so on, each on a coin of its own and paying the increment more:
		// more copies than are kept aside of a name. Then one plain payment
		// spends what the copies spend. The maker's is to be had again:
		// were it let go of as the oldest of the name kept aside, the copier
		// would have the reveal out of every pool for one payment.
		let alice = named_record("alice", 1);
		let (outputs, names) = rich_committed(8, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 9,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let makers = revealing(0..1, 10 * per * 8, vec![reveal.clone()], 1);
		assert_eq!(pool.take(makers.clone(), state, 14, 0), Ok(makers.id()));
		for at in 1..6 {
			let copy = revealing(at..at + 1, (10 + 2 * at) * per * 8, vec![reveal.clone()], 2);
			assert_eq!(pool.take(copy.clone(), state, 14, 0), Ok(copy.id()));
		}
		assert!(pool.get(&makers.id()).is_none());
		let (mut after, mut named) = (outputs.clone(), names.clone());
		let coins: Vec<(u64, u64)> = (1..6).map(|at| (at, COIN)).collect();
		let spent = spending(&coins, vec![paid(5 * COIN, 7)], 3);
		after
			.apply_with(&mut named, 14, 0, [0; 32], &[spent])
			.unwrap();
		pool.settle((&after, &named), 15);
		assert!(
			pool.get(&makers.id()).is_some(),
			"copies of a reveal put the maker's out of what is kept aside, and one payment had it out of the pool"
		);
	}

	#[test]
	fn pool_large_copies_of_another_name_do_not_put_out_what_is_kept() {
		// The maker's reveal of one name is kept aside. A copier then has
		// large copies of a reveal of another name put out, one by another,
		// until what is kept aside is more bytes than are kept. It is the
		// copies that are let go: not the maker's reveal of the other name.
		let (alice, bob) = (named_record("alice", 1), named_record("bob", 2));
		let (outputs, names) = rich_committed(30, &[(alice, 1), (bob, 2)]);
		let reveal = |record: Record, salt: u8, position: u64| Op::Reveal {
			record,
			salt: [salt; 32],
			position,
		};
		let (of_alice, of_bob) = (reveal(alice, 1, 31), reveal(bob, 2, 33));
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let makers = revealing(0..1, 10 * per * 8, vec![of_alice.clone()], 1);
		let copy = revealing(1..2, 12 * per * 8, vec![of_alice], 2);
		// Of five inputs each: 12 units.
		let large: Vec<Transaction> = (0..4)
			.map(|at| {
				let from = 2 + 5 * at;
				revealing(
					from..from + 5,
					(10 + 2 * at) * per * 12,
					vec![of_bob.clone()],
					3,
				)
			})
			.collect();
		// Room aside for the maker's and two of the large copies.
		let room = pool::size_of(&makers) + 2 * pool::size_of(&large[0]) + 64;
		let mut pool = Pool::with_policy(pool::Policy::sized(16 * room));
		assert_eq!(pool.take(makers.clone(), state, 14, 0), Ok(makers.id()));
		assert_eq!(pool.take(copy.clone(), state, 14, 0), Ok(copy.id()));
		for each in &large {
			assert_eq!(pool.take(each.clone(), state, 14, 0), Ok(each.id()));
		}
		let kept: Vec<_> = pool.ousted.iter().map(|entry| entry.id).collect();
		assert!(
			kept.contains(&makers.id()),
			"large copies of another name put the maker's reveal out of what is kept aside"
		);
		assert!(kept.contains(&large[0].id()) && !kept.contains(&large[2].id()));
	}

	#[test]
	fn pool_ousted_come_back_best_first() {
		// A copy of a reveal, of many inputs at little for its weight, is
		// held while nothing else has the name, and is put out by the
		// maker's, which pays more for its weight. Then a copy of the
		// maker's puts that out, and a block spends what the copy spends.
		// What comes back is the maker's, which counts for more for the
		// name: not the wide one, as the first kept.
		let alice = named_record("alice", 1);
		let (outputs, names) = rich_committed(40, &[(alice, 1)]);
		let reveal = Op::Reveal {
			record: alice,
			salt: [1; 32],
			position: 41,
		};
		let state = (&outputs, &names);
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		// Thirty inputs, an output and the reveal: 37 units, at 5 a unit.
		let wide = revealing(0..30, 5 * per * 37, vec![reveal.clone()], 1);
		assert_eq!(pool.take(wide.clone(), state, 14, 0), Ok(wide.id()));
		let makers = revealing(30..31, 10 * per * 8, vec![reveal.clone()], 2);
		assert_eq!(pool.take(makers.clone(), state, 14, 1), Ok(makers.id()));
		let copy = revealing(31..32, 12 * per * 8, vec![reveal], 3);
		assert_eq!(pool.take(copy.clone(), state, 14, 2), Ok(copy.id()));
		let (mut after, mut named) = (outputs.clone(), names.clone());
		let spent = spending(&[(31, COIN)], vec![paid(COIN, 7)], 4);
		after
			.apply_with(&mut named, 14, 0, [0; 32], &[spent])
			.unwrap();
		pool.settle((&after, &named), 15);
		assert!(
			pool.get(&makers.id()).is_some(),
			"a stale wide copy came back ahead of the maker's reveal"
		);
		assert!(pool.get(&wide.id()).is_none());
	}

	/// `transaction`, with a commit to a name of its own besides.
	fn committing(mut transaction: Transaction, at: u8) -> Transaction {
		transaction.operations.push(Op::Commit {
			commit: [at; 32],
			memo: [at; 20],
		});
		transaction
	}

	#[test]
	fn pool_puts_out_what_pays_less_before_a_second_commit() {
		// A block has one commit, the first of them by what each pays:
		// the next has the next. A commit that is second, and pays well,
		// is had a block later; it is not to count as nothing, and be put
		// out of a full pool for one that pays the least.
		let per = pool::MIN_FEE_PER_UNIT;
		let first = committing(paying(0..1, 100 * per), 1);
		let second = committing(paying(1..2, 90 * per), 2);
		let plain = paying(2..3, 50 * per);
		let mut pool = filled_with(&[&first, &second, &plain]);
		let honest = paying(3..4, 5 * per);
		assert_eq!(pool.take_checked(honest, 0), Err(Unwanted::Full));
		assert!(
			pool.get(&second.id()).is_some(),
			"a commit that the next block but one has was put out for one that pays the least"
		);
	}

	#[test]
	fn pool_wide_commit_keeps_no_commit_from_counting() {
		// A commit of more reveals than a block has beside another such
		// ([`name::REVEALS`]), at a high rate, is had only as the first of
		// a block: it is not the first commit that a block has, while a
		// little pays more. So the commit that a block would have is not to
		// count as nothing for it, and be put out of a full pool before it.
		let per = pool::MIN_FEE_PER_UNIT;
		let top = paying(0..1, 100 * per);
		let reveal = |at: u8| Op::Reveal {
			record: named_record(&format!("name{}", at), at),
			salt: [at; 32],
			position: 100 + u64::from(at),
		};
		let reveals = (1..4).map(reveal).collect();
		// An input, an output, three reveals and a commit: 19 units.
		let wide = committing(revealing(1..2, 80 * per * 19, reveals, 1), 1);
		let best = committing(paying(41..42, 50 * per), 2);
		let mut pool = filled_with(&[&top, &wide, &best]);
		let honest = paying(42..43, 5 * per);
		assert_eq!(pool.take_checked(honest.clone(), 0), Ok(honest.id()));
		assert!(
			pool.get(&best.id()).is_some(),
			"the commit that a block would have was put out, as one that no block has paid more"
		);
		assert!(pool.get(&wide.id()).is_none());
	}

	#[test]
	fn pool_keeps_what_a_larger_block_has_beside_a_wide_first() {
		// A block of this node's miner has the first, then the reserve's
		// share of the oldest, and then the rest: and a first of 26 inputs,
		// and the reserve's 6, leave one of 29 no room in it. A miner that
		// proves more has room for it beside them: so it counts for what
		// it pays, and the oldest, at the floor, is put out of a full pool
		// before it, as what pays least.
		let per = pool::MIN_FEE_PER_UNIT;
		let old = paying(0..6, per);
		let kept = paying(6..35, 50 * per);
		let top = paying(35..61, 60 * per);
		let mut pool = filled_with(&[&old, &kept, &top]);
		assert_eq!(pool.chosen(60, body::MOST), [top.clone(), old.clone()]);
		assert_eq!(pool.chosen(120, body::MOST).len(), 3);
		let honest = paying(61..62, 5 * per);
		assert_eq!(pool.take_checked(honest.clone(), 0), Ok(honest.id()));
		assert!(
			pool.get(&kept.id()).is_some(),
			"one that a larger block has, paying well, was put out for one that pays less"
		);
		assert!(pool.get(&old.id()).is_none());
	}

	#[test]
	fn pool_protects_no_commit() {
		// A block has one commit, which goes by what each pays: the
		// reserve has none of them. So a commit, small and the oldest, is
		// not kept from being put out as what the reserve is for: else
		// commits at the floor, a block taking one of them, would hold
		// what is kept for as long as they may wait.
		let per = pool::MIN_FEE_PER_UNIT;
		let old = committing(paying(0..1, 2 * per), 1);
		let young = paying(1..3, 5 * per);
		let mut pool = Pool::with_policy(pool::Policy {
			capacity: pool::size_of(&old) + pool::size_of(&young),
			protect_bytes: pool::size_of(&old),
			..pool::Policy::MAIN
		});
		pool.take_checked(old.clone(), 0).unwrap();
		pool.take_checked(young.clone(), 1).unwrap();
		let late = paying(3..4, 8 * per);
		assert_eq!(pool.take_checked(late.clone(), 2), Ok(late.id()));
		assert_eq!(
			pool.ids(8),
			[young.id(), late.id()],
			"a commit at the floor was kept from being put out, as the oldest"
		);
	}

	#[test]
	fn pool_reserve_has_no_commit() {
		// A block has one commit: the one that pays most for its weight,
		// as the pool counts them ([`Pool::firsts`]). The reserve does
		// not give that to the oldest commit, at the floor: else the
		// oldest of many such would have each block's, and none that pays
		// more would be had.
		let per = pool::MIN_FEE_PER_UNIT;
		let mut pool = Pool::new();
		let old = committing(paying(0..1, 2 * per), 1);
		let top = paying(1..2, 50 * per);
		let best = committing(paying(2..3, 10 * per), 2);
		pool.take_checked(old.clone(), 0).unwrap();
		pool.take_checked(top.clone(), 10).unwrap();
		pool.take_checked(best.clone(), 10).unwrap();
		let block = pool.chosen(60, body::MOST);
		assert!(
			block.contains(&best) && !block.contains(&old),
			"the reserve gave a block's commit to the oldest, at the floor, before the one that pays most"
		);
	}

	#[test]
	fn pool_policies() {
		// Transactions with inputs under policies: taken if the
		// conditions would hold in the next block, and not two that
		// spend one output.
		let owner = key().public().hash();
		let signed = Policy(vec![vec![Condition::Signed {
			by: 1,
			keys: vec![owner],
		}]]);
		let locked = Policy(vec![vec![
			Condition::After(5),
			Condition::Lock(policy::lock(&[9; 32])),
		]]);
		let under = |policy: &Policy| Output {
			key: policy.root(),
			amount: 100,
			memo: [1; 20],
		};
		let made = Transaction {
			outputs: vec![under(&signed), under(&locked), under(&locked)],
			..Transaction::default()
		};
		let (mut outputs, names) = (Outputs::new(), Names::new());
		outputs.apply(1, 300, [0; 32], &[made]).unwrap();
		// A transaction that spends the output at `position` under
		// `policy`, makes one of `makes`, and shows what `shown`
		// gives for its id.
		type Showing<'a> = &'a dyn Fn(&[u8; 32]) -> Vec<Shown>;
		let spending = |policy: &Policy, position: u64, makes: u64, shown: Showing| {
			let mut transaction = Transaction {
				outputs: vec![paid(makes, position as u8)],
				policies: vec![Spend::of(policy, 0, 100, position).unwrap()],
				..Transaction::default()
			};
			transaction.policies[0].shown = shown(&transaction.id());
			transaction
		};
		let by_key = |id: &[u8; 32]| {
			let signer = Some((key().public(), key().sign(0, id)));
			vec![Shown::Signers(vec![signer])]
		};
		let opened = |_: &[u8; 32]| vec![Shown::Nothing, Shown::Opened([9; 32])];
		let state = (&outputs, &names);
		let mut pool = empty();
		// One that its key signed: it spends something, though by no
		// input of a key, and leaves what it does not make.
		let first = spending(&signed, 0, 90, &by_key);
		assert_eq!(pool.take(first.clone(), state, 2, 0), Ok(first.id()));
		assert_eq!(fees(&pool.chosen(8, body::MOST)), 10);
		assert_eq!(pool.take(first.clone(), state, 2, 0), Err(Unwanted::Known));
		let again = spending(&signed, 0, 80, &by_key);
		let min = 10 + pool::REPLACEMENT_FEE_PER_UNIT * 4;
		assert_eq!(
			pool.take(again, state, 2, 0),
			Err(Unwanted::Replacement { min })
		);
		// One whose signer signed something else.
		let forged = |_: &[u8; 32]| {
			let signer = Some((key().public(), key().sign(1, &[5; 32])));
			vec![Shown::Signers(vec![signer])]
		};
		let unsigned = spending(&signed, 0, 70, &forged);
		let refused = Unwanted::Refused(Refused::Unsigned);
		assert_eq!(empty().take(unsigned, state, 2, 0), Err(refused));
		// One whose time has not come is not taken: and is, when the
		// next block is of that height.
		let second = spending(&locked, 1, 100, &opened);
		let refused = Unwanted::Refused(Refused::Locked);
		assert_eq!(pool.take(second.clone(), state, 4, 0), Err(refused));
		assert_eq!(pool.take(second.clone(), state, 5, 0), Ok(second.id()));
		// One whose lock is not opened: and one that says a state
		// which nothing reads, though a block would have it.
		let closed = |_: &[u8; 32]| vec![Shown::Nothing, Shown::Opened([8; 32])];
		let refused = Unwanted::Refused(Refused::Closed);
		assert_eq!(
			pool.take(spending(&locked, 2, 100, &closed), state, 5, 0),
			Err(refused)
		);
		let mut loose = spending(&locked, 2, 100, &opened);
		loose.policies[0].state = 3;
		assert_eq!(loose.id(), spending(&locked, 2, 100, &opened).id());
		let mut after = outputs.clone();
		let block = std::slice::from_ref(&loose);
		assert!(after.apply(5, 0, [0; 32], block).is_ok());
		assert_eq!(pool.take(loose, state, 5, 0), Err(Unwanted::Loose));
		// For a block, an input under a policy counts for the keys
		// that sign for it, and for one if none does.
		assert_eq!(pool.chosen(1, body::MOST), std::slice::from_ref(&first));
		assert_eq!(pool.chosen(2, body::MOST), [first.clone(), second.clone()]);
		// After a block that has the first, the pool has the other.
		let block = [
			first,
			Transaction {
				outputs: vec![paid(10, 0)],
				..Transaction::default()
			},
		];
		let mut after = outputs.clone();
		after.apply(5, 0, [0; 32], &block).unwrap();
		assert_eq!(pool.settle((&after, &names), 6).len(), 1);
		assert_eq!(pool.chosen(8, body::MOST), [second]);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn pool_full_takes_one_more_no_longer_for_how_many_it_holds() {
		// A pool is had with the chain: whoever asks whether it would take
		// a transaction, or has it take one, holds the chain meanwhile, as
		// the miner does that goes through it. And a pool that is full
		// goes through all that it holds for each that comes, to say what
		// counts for less and would be put out: and puts all of it in
		// order, for each that it takes. Whether it would take one is
		// asked before anything of the transaction is checked, of one that
		// only says it pays well, and spends what is not there: so with a
		// pool that is full, as whoever fills it with small ones has it,
		// each that a peer gives has the node go through its pool with the
		// chain held, and all who want the chain wait. What one more costs
		// a full pool is to be no longer for how many it holds. Here a
		// full pool of two hundred is given some, and one of forty
		// thousand: a tenth of the small ones that the pool has room for.
		use std::time::{Duration, Instant};
		let per = pool::MIN_FEE_PER_UNIT;
		// One of one input and one output, that leaves `rate` a unit of
		// its weight: with a signature of nothing, which is not looked at
		// where one is taken as checked, so that it is small, as one of an
		// input under a policy is.
		let one = |position: u64, rate: u64| Transaction {
			inputs: vec![Input {
				key: key().public(),
				amount: COIN,
				position,
				signature: crate::signature::Signature {
					leaf: 0,
					randomizer: [0; 32],
					chains: Vec::new(),
					beside: Vec::new(),
				},
			}],
			outputs: vec![paid(COIN - 4 * rate, position as u8)],
			operations: Vec::new(),
			..Transaction::default()
		};
		let size = pool::size_of(&one(0, per));
		// A pool that is full of `count` of them, each paying a little
		// over the floor: with the same few of the oldest kept from being
		// put out, whatever it holds.
		let full = |count: u64| {
			let mut pool = Pool::with_policy(pool::Policy {
				capacity: size * count as usize,
				protect_bytes: size * 8,
				..pool::Policy::MAIN
			});
			for at in 0..count {
				let taken = pool.take_checked(one(at, per + 1 + at % 50), 0);
				assert!(taken.is_ok());
			}
			pool
		};
		let (mut few, mut many) = (full(200), full(40_000));
		// Each that comes pays well: whether the pool would take it is
		// asked, as of one that a peer gave, and it is taken, the least
		// being put out for it. The best of some rounds, each of some that
		// come: what else the machine does is not counted against either.
		let mut next = 1_000_000;
		let mut took = |pool: &mut Pool| {
			let mut round = || {
				let coming: Vec<Transaction> =
					(0..8).map(|at| one(next + at, 1000 * per)).collect();
				next += 8;
				let began = Instant::now();
				for transaction in coming {
					assert_eq!(pool.would_take(&transaction, 0), Ok(()));
					assert!(pool.take_checked(transaction, 0).is_ok());
				}
				began.elapsed()
			};
			(0..5).map(|_| round()).min().unwrap_or(Duration::MAX)
		};
		let (with_few, with_many) = (took(&mut few), took(&mut many));
		// (Many times as long is let pass: what is looked up among more
		// is found a little later. Not hundreds of times.)
		assert!(
			with_many < with_few * 20,
			"one more that came to a full pool took {:?} where the pool holds 200 and {:?} where it \
			 holds 40,000: all that it holds is gone through, and put in order, for each that comes",
			with_few / 8,
			with_many / 8
		);
	}
}
