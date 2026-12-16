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
//! - The pool holds so many bytes ([`CAPACITY`]). When it is full, a
//!   transaction that pays more for its weight puts out the one that
//!   pays least, and the least that the pool takes rises to what that
//!   one paid and the increment, and falls back to the floor by halves
//!   ([`Pool::admission_fee`]). The oldest transactions, so many bytes
//!   of them ([`PROTECT_BYTES`]), are not put out, and are taken
//!   whatever that least is: they are what the reserve is for.
//! - A miner fills a block first with the one that pays most for its
//!   weight, however large; then with the transactions that have
//!   waited longest, oldest first, for a share of it besides
//!   ([`RESERVE_PERCENT`], the reserve), whatever they pay; and the
//!   rest by what they pay for their weight, most first
//!   ([`Pool::chosen`]).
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

/// How many inputs a block of a miner as it is by default has room for
/// ([`crate::config::DEFAULT_MAX_BLOCK_LEAVES`], fifteen a leaf): what
/// a block is taken to be, to say what a payment is to pay.
pub const BLOCK_INPUTS: usize = 60;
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
const CONFIRMED_KEPT: usize = 5000;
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
	/// does, which it would not replace.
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
}

impl Entry {
	/// What it pays for its weight, by 2^16 a unit.
	fn rate(&self) -> u128 {
		rate(self.fee, self.weight)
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
	/// unit, how long it waited, and when it went in: the first first.
	confirmed: VecDeque<(u64, u64, u64)>,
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
	/// How many it let go of to make room for others that paid more; and
	/// how many it did not take, having no room for them.
	evicted: u64,
	full: u64,
}

/// How many transactions the shelf holds at the most; and, of the pool's
/// bytes, what part.
const SHELF: usize = 1024;
const SHELF_PART: usize = 4;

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
	let put = |operation: &Op| match operation {
		Op::Reveal { record, .. } | Op::Update { record, .. } => Some(record.name.place()),
		_ => None,
	};
	transaction.operations.iter().filter_map(put)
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
			blocks: VecDeque::new(),
			shelf: VecDeque::new(),
			shelved: 0,
			returned: Vec::new(),
			evicted: 0,
			full: 0,
		}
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
	/// oldest, while their bytes fit what is kept. (Of the pool without
	/// those of the ids `without`.)
	fn protected_until(&self, without: &[Digest]) -> Option<(u64, u64)> {
		let budget = self.protect_budget();
		let (mut used, mut last) = (0, None);
		for entry in self.oldest().filter(|entry| !without.contains(&entry.id)) {
			used += entry.size;
			if used > budget {
				break;
			}
			last = Some(entry.age());
		}
		last
	}

	/// Whether a transaction of `size` bytes, of the age `age`, would be
	/// among those kept from being put out.
	fn would_protect(&self, age: (u64, u64), size: usize) -> bool {
		let budget = self.protect_budget();
		let mut used = size;
		for id in self.by_age.range(..age).map(|(_, id)| id) {
			used += self.held[id].size;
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
		let (id, fee, weight, size, odds) = self.asks(&transaction, (arrived, now))?;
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
		};
		self.next += 1;
		// What it replaces goes first, so that its room counts: and is
		// had again if there is no room for this all the same.
		let replaced: Vec<Entry> = odds.iter().filter_map(|id| self.remove(id)).collect();
		if let Err(unwanted) = self.make_room(entry.size, entry.rate(), now) {
			for entry in replaced {
				self.add(entry);
			}
			return Err(unwanted);
		}
		self.add(entry);
		Ok(id)
	}

	/// Whether the pool would take `transaction` at `now` by all that it
	/// asks of one, short of whether it holds in a block: so that one
	/// that it would not is not checked for that, which is most of the
	/// work. (Whether it pays enough goes by the amounts that it says it
	/// spends, which are held to the outputs only then.)
	pub fn would_take(&mut self, transaction: &Transaction, now: u64) -> Result<(), Unwanted> {
		let (_, fee, weight, size, odds) = self.asks(transaction, (now, now))?;
		// And whether there is room for it, or would be made: as there is
		// not, in a full pool, where what would be put out pays as much.
		if !self.would_make_room(size, rate(fee, weight), &odds) {
			self.full += 1;
			return Err(Unwanted::Full);
		}
		Ok(())
	}

	/// Whether room would be made for `size` bytes, for what pays
	/// `paying` (by 2^16 a unit), with those of the ids `odds` let go
	/// first, as what it takes the place of: as [`Pool::make_room`]
	/// would make it, short of putting anything out.
	fn would_make_room(&self, size: usize, paying: u128, odds: &[Digest]) -> bool {
		let odd = |id: &Digest| self.held.get(id).map(|entry| entry.size);
		let freed: usize = odds.iter().filter_map(odd).sum();
		let mut room = self.policy.capacity.saturating_sub(self.bytes - freed);
		if room >= size {
			return true;
		}
		// (What pays less than it, and is not kept from being put out,
		// would be put out the least first, until there were room: so
		// there would be room if there is with all of that out.)
		let until = self.protected_until(odds);
		let out = self.held.values().filter(|entry| {
			!odds.contains(&entry.id)
				&& until.is_none_or(|until| entry.age() > until)
				&& entry.rate() < paying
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
	/// as one that came at `arrived`: its id, fee, weight and size, and
	/// what it takes the place of.
	#[allow(clippy::type_complexity)]
	fn asks(
		&mut self,
		transaction: &Transaction,
		(arrived, now): (u64, u64),
	) -> Result<(Digest, u64, u64, usize, Vec<Digest>), Unwanted> {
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
		// oldest, which are taken whatever is asked.
		let (fee, weight) = (transaction.fee(), self.policy.weights.weigh(transaction));
		let floor = self.policy.min_fee(weight);
		if fee < floor {
			return Err(Unwanted::FeeTooLow { min: floor });
		}
		let size = size_of(transaction);
		self.settle_rolling(now);
		let asked = self.rolling_rate(now);
		if rate(fee, weight) < asked && !self.would_protect((arrived, self.next), size) {
			let min = per_unit(asked).saturating_mul(weight);
			return Err(Unwanted::FeeTooLow { min });
		}
		// What it is at odds with: it takes their place, if it pays
		// for that. A name that one of the pool has to do with is to
		// be had only by one that takes the place of that one.
		let mut odds: Vec<Digest> = spends(transaction)
			.filter_map(|position| self.spent.get(&position).copied())
			.collect();
		odds.sort();
		odds.dedup();
		let named = |place: u128| {
			self.named
				.get(&place)
				.is_some_and(|holder| !odds.contains(holder))
		};
		if names_of(transaction).any(named) {
			return Err(Unwanted::Named);
		}
		// Nor does one take the place of a reveal of a name and leave it
		// out. A reveal is signed by nobody, and anyone who sees it can
		// put it in a transaction of their own: one that takes the place
		// of that, and then another without it, would have the reveal be
		// in no pool, and the name be for whoever commits to it next. So
		// each reveal of what is taken the place of is in this one too.
		// And it is had only by one that spends an input of that one, as
		// none but whoever made it can: else another could have it in
		// one of their own that no miner would have soon, as of more
		// inputs than a block has room for beside others, and so keep
		// the name from being had until the commitment is past its time.
		let reveals = |operations: &[Op]| -> Vec<Op> {
			let reveal = |operation: &&Op| matches!(operation, Op::Reveal { .. });
			operations.iter().filter(reveal).cloned().collect()
		};
		let keeps = reveals(&transaction.operations);
		let mut own: Option<HashSet<u64>> = None;
		for odd in &odds {
			let held = &self.held[odd].transaction;
			let dropped = reveals(&held.operations);
			if dropped.is_empty() {
				continue;
			}
			if dropped.iter().any(|reveal| !keeps.contains(reveal)) {
				return Err(Unwanted::Named);
			}
			let own = own.get_or_insert_with(|| inputs_at(transaction).collect());
			if !inputs_at(held).any(|position| own.contains(&position)) {
				return Err(Unwanted::Named);
			}
		}
		if !odds.is_empty() {
			let replaced: u64 = odds.iter().map(|id| self.held[id].fee).sum();
			let more = self.policy.replacement_per_unit.saturating_mul(weight);
			let min = replaced.saturating_add(more);
			if fee < min {
				return Err(Unwanted::Replacement { min });
			}
		}
		if size > self.policy.capacity {
			return Err(Unwanted::Full);
		}
		Ok((id, fee, weight, size, odds))
	}

	/// Puts out what pays least for its weight, of what is not kept
	/// from that, until there is room for `size` bytes: raising the
	/// least that the pool takes past each. Or nothing, if what would
	/// be put out pays as much as `paying` (by 2^16 a unit).
	fn make_room(&mut self, size: usize, paying: u128, now: u64) -> Result<(), Unwanted> {
		if self.bytes + size <= self.policy.capacity {
			return Ok(());
		}
		let until = self.protected_until(&[]);
		let mut least: Vec<&Entry> = self
			.held
			.values()
			.filter(|entry| until.is_none_or(|until| entry.age() > until))
			.collect();
		least.sort_by_key(|entry| (entry.rate(), Reverse(entry.age())));
		let mut room = self.policy.capacity.saturating_sub(self.bytes);
		let mut out = Vec::new();
		for entry in least {
			if room >= size {
				break;
			}
			if entry.rate() >= paying {
				self.full += 1;
				return Err(Unwanted::Full);
			}
			room += entry.size;
			out.push((entry.id, entry.rate()));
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
	/// The first place is the one where a transaction that is more than
	/// there is room for beside others is had, alone ([`Filling::add`]:
	/// and so with the leaves of a block's proof, which whoever proves
	/// counts the first of though it is more than they are to be). It
	/// is for what pays most: so such a one is in a block once nothing
	/// pays more, and pays for the block. Were it for the oldest, a
	/// sender would have whole blocks for the floor, by waiting; and were
	/// it for none, such a one would wait for ever, whatever it said
	/// that it paid, and so put out of the pool what pays less, for
	/// nothing.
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
		// goes past one that never fits in it, as one more commit of a
		// name than a block may have, or one of more inputs than the
		// share: that does not stop the rest.)
		let percent = self.policy.reserve_percent;
		let reserve_inputs = inputs * percent / 100;
		let reserve_bytes = bytes.saturating_sub(empty) * percent / 100;
		if reserve_inputs > 0 {
			filling.began = (filling.inputs, filling.size);
			let most = (filling.inputs + reserve_inputs).min(inputs);
			let bytes = (filling.size + reserve_bytes).min(bytes);
			for entry in self.oldest() {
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
		gone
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
		for entry in gone {
			let outputs = &entry.transaction.outputs;
			if outputs.is_empty() || !outputs.iter().all(|output| made.contains(output)) {
				continue;
			}
			let waited = at.saturating_sub(entry.arrived);
			self.confirmed.push_back((entry.per_unit(), waited, at));
			if self.confirmed.len() > CONFIRMED_KEPT {
				self.confirmed.pop_front();
			}
		}
	}

	/// The least rate, base units a unit of weight, at which the pool
	/// has seen transactions go into a block within `target` seconds:
	/// of those it saw at or above that rate (that went into blocks of
	/// late, or wait still and have waited longer than that), so many
	/// of them in time ([`SUCCESS`]). None, until it has seen enough.
	pub fn estimate(&self, target: u64, now: u64) -> Option<u64> {
		let lately = |(_, _, at): &&(u64, u64, u64)| now.saturating_sub(*at) < CONFIRMED_FOR;
		let mut samples: Vec<(u64, bool)> = self
			.confirmed
			.iter()
			.filter(lately)
			.map(|(rate, waited, _)| (*rate, *waited <= target))
			.collect();
		let waiting = self
			.held
			.values()
			.filter(|entry| now.saturating_sub(entry.arrived) > target);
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
	/// while what it holds would fit a block (there is nothing to wait
	/// behind); or else what it has seen, and that at the least.
	pub fn suggest(&self, target: u64, now: u64) -> u64 {
		let least = self.admission_fee(now);
		let inputs: usize = self.held.values().map(Entry::inputs).sum();
		if inputs < self.block_inputs() {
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
	/// most of the last blocks had, and as many as a block of a miner as
	/// it is by default has room for at the least ([`BLOCK_INPUTS`]).
	/// Miners that prove more make larger blocks, and what waits clears
	/// sooner for it.
	pub fn block_inputs(&self) -> usize {
		self.blocks
			.iter()
			.copied()
			.max()
			.unwrap_or(0)
			.max(BLOCK_INPUTS)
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
		// Not within a minute: they all waited longer.
		assert_eq!(pool.estimate(60, 300), None);
		// What the pool holds fits a block: the least that it takes.
		assert_eq!(pool.suggest(pool::TARGET_BLOCK, 300), per);
		// Those that wait still and have waited longer than the time
		// count against their rate.
		assert_eq!(pool.estimate(pool::TARGET_BLOCK, 10_000), Some(2 * per));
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
		use crate::pool::{BLOCK_INPUTS, CAPACITY, PROTECT_BYTES, Policy};
		assert_eq!(Policy::sized(CAPACITY), Policy::MAIN);
		let small = Policy::sized(8 << 20);
		assert_eq!((small.capacity, small.protect_bytes), (8 << 20, 512 << 10));
		let large = Policy::sized(1 << 30);
		assert_eq!(large.protect_bytes, PROTECT_BYTES);
		let mut pool = Pool::new();
		assert_eq!(pool.block_inputs(), BLOCK_INPUTS);
		pool.block_came(5);
		assert_eq!(pool.block_inputs(), BLOCK_INPUTS);
		pool.block_came(15_000);
		pool.block_came(40);
		assert_eq!(pool.block_inputs(), 15_000);
		// A day of blocks later, it is forgotten.
		for _ in 0..144 {
			pool.block_came(60);
		}
		assert_eq!(pool.block_inputs(), BLOCK_INPUTS);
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
		// What pays most is first in a block, before the oldest: one of
		// more inputs than a block has room for beside them, alone; and
		// one of more outputs than the leaves of a block's proof may hold
		// beside them, where whoever proves counts it though it is more.
		// So neither waits for ever, whatever it says that it pays, and
		// puts out of the pool for nothing what pays less: it pays.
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
		// that leaves the reveal out, so that no pool has it, or keep it
		// where no miner has it soon. Neither is had: only one that spends
		// what the first spends, as its maker's would, and that keeps the
		// reveal.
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
}
