//! The node's wallet: keys made from a seed, the outputs that are paid
//! to them, and the transactions that spend those.
//!
//! # Keys
//!
//! The wallet has one secret, its **seed**: thirty-two bytes from the
//! system, made when the wallet is first made. Every key is made from
//! the seed and a number, the first being nothing ([`Wallet::secret`]):
//! so whoever has the seed has every key, and nothing else of the
//! wallet is secret. What is kept of a key is what all may know of it,
//! which one-time keys of its sixteen have signed, and whether
//! anything was ever paid to it.
//!
//! A key signs sixteen times and no more ([`crate::signature`]). So a
//! key is paid to once, where the wallet has the choosing: the
//! **current** key is the first that nothing was ever paid to, and is
//! what the wallet gives as its address, what its miner is paid to,
//! and what takes the change of what it sends. When something is paid
//! to it, the next is the current one. A key that is paid to more than
//! once all the same (an address that was given to two payers) has all
//! that it holds spent together, by one signature.
//!
//! A one-time key is kept as used, in the wallet's file, before the
//! signature that it makes leaves the wallet: so that a node that is
//! stopped at the worst time has wasted a one-time key, and never used
//! one twice.
//!
//! # Following the chain
//!
//! The wallet is told when the chain has another last block
//! ([`Wallet::follow`]). It goes through each block since the one that
//! it had come to: an output paid to the hash of one of its keys is
//! its own, with the position that the block gave it; and what a block
//! takes out of the tree, at a position that the wallet has, is spent.
//! It remembers the blocks that it went through, the last thousand of
//! them, and what each did to it: so when the chain goes over to
//! another branch, the blocks that are no longer of the chain are
//! taken back, and those of the branch gone through.
//!
//! Where it cannot do that (the chain has begun again from a proof,
//! past where the wallet had come to, so that the blocks between are
//! not had) it reads every output that the chain has, and takes for
//! its own each that is paid to one of its keys ([`Wallet::scan`]).
//! That finds what is unspent, which is what there is to find.
//!
//! # Paying
//!
//! [`Wallet::pay`] makes a transaction: it spends enough of what the
//! wallet has to make what is asked and leave what is asked, with all
//! that each key it draws on holds, and pays the rest to the current
//! key. What it spends is kept as sent, and is not spent again while
//! the transaction waits in the pool: if the pool has it no longer and
//! no block has spent it, it is the wallet's to spend again.
//!
//! # Paying by a slate
//!
//! Two wallets may agree a payment by passing a file between them
//! ([`crate::slate`]). The wallet that pays begins it
//! ([`Wallet::begin`]), and remembers that it did, with the amount.
//! The wallet that is paid answers with the hash of a key of its own
//! ([`Wallet::answer`]): its current key, which it then holds to be
//! paid to, so that the next thing is paid to another. The wallet
//! that pays finishes it ([`Wallet::finish`]): it pays that key, if
//! the slate is one that it began and has not finished, of the amount
//! that it began it with. So an answer cannot be used twice, nor to
//! have more paid than was meant. Nothing is set aside meanwhile:
//! what is spent is chosen when the payment is finished.
//!
//! # Names
//!
//! The wallet takes names ([`crate::name`]), each by two transactions
//! of its own. [`Wallet::commit`] commits to a name, with a key of
//! the wallet's that is to own it, which is held for that and is
//! never what the wallet is paid to: the salt of the commitment is
//! made from the seed, the name and that key's number, so that
//! whoever has the wallet's file has it. When a block has the
//! commitment the wallet knows where it lies, and
//! [`Wallet::reveal`] registers the name. [`Wallet::update`] puts a
//! name of the wallet's under another key, with another value: a key
//! of this wallet's, or of another's, which is how a name is given.
//! The key that owned the name signs that, with a one-time key as
//! any signature is made.
//!
//! What a name stands for is, unless another is said, the hash of a
//! key of the wallet's that is held for it too: so that what is paid
//! to the name is the wallet's. That key signs sixteen times, as any
//! does: a name that is paid often is to be given another value now
//! and then.
//!
//! Each of those transactions spends something of the wallet's, as a
//! payment does, and pays it all back to the wallet but what it
//! leaves: an operation is paid for by the transaction that has it.
//!
//! The wallet keeps the names that it has committed to, and those
//! that it has seen a block put under a key of its own. Whose a name
//! is, it does not keep: that is the chain's to say, and is asked of
//! it.
//!
//! # Policies
//!
//! A key of the wallet's may be one of a policy's
//! ([`crate::policy`]): [`Wallet::hold`] gives one that is held for
//! that, and is never what the wallet is paid to. The wallet does not
//! keep policies, nor the outputs under them: whoever spends one says
//! which policy and where, and [`Wallet::sign`] signs a transaction's
//! inputs under policies with each key of the wallet's that their
//! leaves list, while more signers are wanted. A key that signs a
//! transaction signs with a one-time key that has not signed; one
//! that signs a state of a channel, with the one-time key of that
//! state's number, as the rule is, and so a key of the wallet's signs
//! the states below sixteen, each once.
//!
//! # The file
//!
//! All of that is in one file, written whole each time it changes, to
//! another name first and then given its own: so the file is what it
//! was or what it is to be. The seed is in it as it is. Whoever can
//! read the file can spend what the wallet has: it is the file, and no
//! word, that is to be kept from others.

use crate::aead;
use crate::blake3;
use crate::body::Body;
use crate::chain::{Chain, Seen, UNDO};
use crate::error::{Code, Error};
use crate::hash::{Digest, Domain, hash_in};
use crate::mldsa;
use crate::name::{Name, Op, REVEAL_UNTIL, Record};
use crate::names::Names;
use crate::outputs::Outputs;
use crate::payment::{self, Input, MEMO, Output, Transaction};
use crate::phrase;
use crate::platform;
use crate::policy::{self, Condition, Shown};
use crate::pool::{DUST, REPLACEMENT_FEE_PER_UNIT, Weights};
use crate::random;
use crate::sealed;
use crate::signature::{PLAIN, Public, Secret, Signature};
use crate::slate::Slate;
use crate::store::Store;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::Path;

/// How many of the blocks that the wallet has gone through it
/// remembers, to take them back by: as many as a chain can take back.
pub const TRAIL: usize = 1024;
const _: () = assert!(TRAIL >= UNDO);

/// The tables of the wallet's store ([`Wallet::records`]): what is one
/// of the wallet's (its secret, the height it has come to, and how many
/// keys were found again); its keys, by number; the blocks it went
/// through, by height; its outputs, by position; the payments begun, by
/// slate; the names, by name; what it answered, by key; what it is
/// sending, by id; and its list, by row. Numbers that are keys are the
/// greatest byte first, so that they are in their order.
const ONE: &str = "wallet";
const KEYS: &str = "keys";
const TRAIL_OF: &str = "trail";
const OUTPUTS: &str = "outputs";
const BEGUN: &str = "begun";
const NAMES: &str = "names";
const ANSWERED: &str = "answered";
const SENDING: &str = "sending";
const ROWS: &str = "rows";
const TABLES: [&str; 9] = [
	ONE, KEYS, TRAIL_OF, OUTPUTS, BEGUN, NAMES, ANSWERED, SENDING, ROWS,
];

/// What the wallet's store holds, or is to: each table's keys and their
/// values.
type Records = BTreeMap<(&'static str, Vec<u8>), Vec<u8>>;

/// Where a wallet is kept: its store, and what was last written to it,
/// so that what is written next is what has changed and no more.
struct Kept {
	store: Store,
	records: Records,
}

/// The `N` bytes that `left` begins with, and `left` after them.
fn take<const N: usize>(left: &mut &[u8]) -> Option<[u8; N]> {
	let (taken, rest) = left.split_at_checked(N)?;
	*left = rest;
	taken.try_into().ok()
}

/// How many keys past the last that anything was paid to a wallet made
/// again from its phrase makes, and looks for what was paid to: as the
/// wallet that it was may have given out so many and been paid to none
/// of them yet ([`Wallet::restore`]). (In a test, fewer: a key takes a
/// while to make.)
pub const GAP: u32 = if cfg!(test) { 4 } else { 20 };

/// How many times a password is hashed for the key that the wallet's
/// secret is locked under, so that each guess at it costs as much: about
/// a quarter of a second. (A test's wallet, a few times.) The number is
/// kept with what is locked, so that it can change.
const ROUNDS: u32 = if cfg!(test) { 16 } else { 1 << 20 };

/// What [`Wallet::open_with`] asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
	/// A password for a wallet that is being made: none, for none.
	New,
	/// The password of a wallet that has one.
	Unlock,
}

/// What a wallet's keys are made from: the entropy of its phrase
/// ([`crate::phrase`]), or the seed as it is, of a wallet made before
/// there were phrases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Root {
	Phrase([u8; phrase::ENTROPY_BYTES]),
	Seed([u8; 32]),
}

impl Root {
	/// As it is kept: which it is, and its bytes.
	fn to_bytes(self) -> Vec<u8> {
		match self {
			Root::Phrase(entropy) => [&[1][..], &entropy].concat(),
			Root::Seed(seed) => [&[0][..], &seed].concat(),
		}
	}

	/// What `bytes` say, if they are one.
	fn from_bytes(bytes: &[u8]) -> Option<Self> {
		match bytes.split_first()? {
			(1, entropy) => entropy.try_into().ok().map(Root::Phrase),
			(0, seed) => seed.try_into().ok().map(Root::Seed),
			_ => None,
		}
	}

	/// The seed: of a phrase's entropy, or the seed itself.
	fn seed(self) -> [u8; 32] {
		match self {
			Root::Phrase(entropy) => phrase::seed(&entropy),
			Root::Seed(seed) => seed,
		}
	}
}

/// The wallet's secret, as it is kept: its [`Root`], plain or locked
/// under a password:
///
/// ```text
/// 0 | root: 1 | entropy (16), or 0 | seed (32)                 no password
/// 1 | rounds (4) | salt (16) | nonce (12) | sealed: the root, and the tag (16)
/// ```
///
/// Locked with ChaCha20-Poly1305 ([`crate::aead`]), under a key that is
/// the password and the salt hashed `rounds` times; what is before what
/// is sealed is what the seal is of besides.
fn seal_secret(root: Root, password: &str) -> Result<Vec<u8>, Error> {
	let plain = root.to_bytes();
	if password.is_empty() {
		return Ok([&[0][..], &plain].concat());
	}
	let salt: [u8; 16] = random::bytes()?;
	let nonce: [u8; aead::NONCE_LEN] = random::bytes()?;
	let mut out = vec![1];
	out.extend(ROUNDS.to_le_bytes());
	out.extend(salt);
	out.extend(nonce);
	let key = password_key(password, &salt, ROUNDS);
	let sealed = aead::seal(&key, &nonce, &out, &plain);
	out.extend(sealed);
	Ok(out)
}

/// The key that a secret is locked under, of `password`.
fn password_key(password: &str, salt: &[u8], rounds: u32) -> [u8; 32] {
	let mut key = hash_in(Domain::Password, &[salt, password.as_bytes()]);
	for _ in 0..rounds {
		key = hash_in(Domain::Password, &[&key]);
	}
	key
}

/// Whether the secret `record` is locked.
fn locked(record: &[u8]) -> bool {
	record.first() == Some(&1)
}

/// What the secret `record` is, opened with `password` if it is locked.
fn open_secret(record: &[u8], password: &str) -> Result<Root, Error> {
	const HEADER: usize = 1 + 4 + 16 + aead::NONCE_LEN;
	let plain = match record.first() {
		Some(0) => record[1..].to_vec(),
		Some(1) if record.len() > HEADER => {
			let rounds = u32::from_le_bytes(record[1..5].try_into().expect("four bytes"));
			let nonce = record[21..HEADER].try_into().expect("a nonce");
			let key = password_key(password, &record[5..21], rounds);
			let opened = aead::open(&key, &nonce, &record[..HEADER], &record[HEADER..]);
			opened.ok_or(Code::WalletPassword)?
		}
		_ => return Err(Code::WalletCorrupt.into()),
	};
	Ok(Root::from_bytes(&plain).ok_or(Code::WalletCorrupt)?)
}

/// For how many blocks a slate that the wallet answered is counted as
/// to be paid to it, if no block pays it: as long as a block can be
/// taken back.
pub const ANSWERED_FOR: u32 = UNDO as u32;

/// What the salt of a commitment to a name is made from, with the
/// seed, the name and the number of the key that is to own it.
const SALT_LABEL: &[u8] = b"tabminer: the salt of a name";

/// What a key is made from, with the seed and the key's number.
const KEY_LABEL: &[u8] = b"tabminer: a key of the wallet";

/// What the wallet follows: a chain, or as much of one as was copied
/// out for it, so that it follows with the chain let go
/// ([`Chain::seen`]).
pub trait Followed {
	/// The last block of the chain, and its height.
	fn best(&self) -> Digest;
	fn height(&self) -> u32;
	/// The id of the block of the chain at a height.
	fn at(&self, height: u32) -> Option<Digest>;
	/// The body of a block, and the next position as it was before
	/// the block at a height.
	fn body(&self, id: &Digest) -> Option<Body>;
	fn next_before(&self, height: u32) -> Option<u64>;
	/// The outputs and the names after the last block.
	fn outputs(&self) -> &Outputs;
	fn names(&self) -> &Names;
}

impl Followed for Chain {
	fn best(&self) -> Digest {
		Chain::best(self)
	}

	fn height(&self) -> u32 {
		Chain::height(self)
	}

	fn at(&self, height: u32) -> Option<Digest> {
		Chain::at(self, height)
	}

	fn body(&self, id: &Digest) -> Option<Body> {
		Chain::body(self, id)
	}

	fn next_before(&self, height: u32) -> Option<u64> {
		Chain::next_before(self, height)
	}

	fn outputs(&self) -> &Outputs {
		Chain::outputs(self)
	}

	fn names(&self) -> &Names {
		Chain::names(self)
	}
}

impl Followed for Seen {
	fn best(&self) -> Digest {
		Seen::best(self)
	}

	fn height(&self) -> u32 {
		Seen::height(self)
	}

	fn at(&self, height: u32) -> Option<Digest> {
		Seen::at(self, height)
	}

	fn body(&self, id: &Digest) -> Option<Body> {
		Seen::body(self, id)
	}

	fn next_before(&self, height: u32) -> Option<u64> {
		Seen::next_before(self, height)
	}

	fn outputs(&self) -> &Outputs {
		Seen::outputs(self)
	}

	fn names(&self) -> &Names {
		Seen::names(self)
	}
}

/// A key of the wallet, as it is kept: what all may know of it, which
/// of its one-time keys have signed, a bit for each, and whether
/// anything was ever paid to it, or it was given to be paid to by a
/// slate.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Key {
	public: Public,
	hash: Digest,
	used: u16,
	paid: bool,
}

/// What has become of an output of the wallet's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
	/// It is there to be spent.
	Unspent,
	/// A transaction of the wallet's, of this id, spends it: which is
	/// in no block yet.
	Sent(Digest),
	/// The block of this height spent it.
	Spent(u32),
}

/// An output that is, or was, the wallet's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owned {
	pub amount: u64,
	pub memo: [u8; MEMO],
	/// The height of the block that made it.
	pub made: u32,
	/// Which of the wallet's keys it is paid to.
	pub key: u32,
	pub state: State,
}

/// A name that the wallet has to do with: one that it committed to,
/// or that a block put under a key of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named {
	pub name: Name,
	/// Which of the wallet's keys the wallet's commitment to the name
	/// says is to own it, and what it says the name is to stand for:
	/// or, of a name that the wallet did not commit to, what a block
	/// said of it.
	pub key: u32,
	pub value: Digest,
	/// Where the wallet's commitment lies, and the height of the
	/// block that made it: none, while no block has it.
	pub committed: Option<(u64, u32)>,
}

impl Named {
	/// The height of the last block that the name may be revealed
	/// in, if its commitment is in a block.
	pub fn until(&self) -> Option<u32> {
		self.committed
			.map(|(_, made)| made.saturating_add(REVEAL_UNTIL))
	}
}

/// Why the wallet does not make a payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unable {
	/// Nothing is to be paid: or more than there can be.
	Amount,
	/// What can be spent is less than what is asked, with what is to
	/// be left: it is this much.
	Short(u64),
	/// The wallet's file could not be written: and nothing is signed
	/// that the file does not know of.
	Unkept,
	/// A slate that is answered already, where one that is not is
	/// wanted: or one that is not, where an answer is.
	Answered,
	Unanswered,
	/// A slate that this wallet did not begin, or has finished: or
	/// one that it began for another amount, or to leave another
	/// fee.
	Unknown,
	Changed,
	/// A name that the wallet has committed to, in a block, whose
	/// time to be revealed is not past.
	Committed,
	/// A name that the wallet has not committed to: or has, in no
	/// block yet: or has, too long ago to reveal it.
	Unnamed,
	Uncommitted,
	Late,
	/// A name whose owner is no key of the wallet's: or a key that
	/// has no one-time key left to sign with, or has signed already
	/// with the one that is to sign.
	Unowned,
	Worn,
	/// A fee of less than what is to be paid, at the least, `min`.
	Fee {
		min: u64,
	},
	/// A payment that a block has, which is not to be taken back or
	/// sped up: or one that is neither begun nor sent.
	Landed,
	Unpending,
	/// A payment with no change of the wallet's to pay a higher fee
	/// from.
	NoChange,
	/// A payment sent by a wallet of a form before this one, which
	/// did not keep it: it is not to be sent again.
	Forgotten,
}

/// What the wallet has, in sum.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balance {
	/// What can be spent now, and in how many outputs.
	pub spendable: u64,
	pub outputs: usize,
	/// What the wallet's own transactions that are in no block yet pay
	/// back to it: their change, coming.
	pub pending: u64,
	/// What is to be paid to the wallet by the slates it answered, which
	/// no block has paid yet. Whoever began a slate may never finish
	/// it, so it is not counted as coming: only as told of.
	pub unverified: u64,
	/// What the wallet's transactions that are in no block yet spend:
	/// about to leave.
	pub locked: u64,
}

/// What a block settled of the wallet's, to be told of
/// ([`Wallet::take_settled`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
	/// A slate that the wallet answered was paid, so much, by the block
	/// of this height.
	Received(u64, u32),
	/// A transaction of the wallet's, of this id, which paid so much to
	/// others, is in the block of this height.
	Sent(Digest, u64, u32),
}

/// What a transaction of the wallet's leaves for whoever mines it: so
/// much in all, or so much a unit of its weight ([`Weights`]), the
/// whole of which is had once what it spends is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fee {
	Total(u64),
	PerUnit(u64),
}

impl Fee {
	/// The fee of a transaction of `weight`.
	pub fn of(self, weight: u64) -> u64 {
		match self {
			Fee::Total(fee) => fee,
			Fee::PerUnit(rate) => rate.saturating_mul(weight),
		}
	}
}

/// A transaction of the wallet's that is in no block yet: as it was
/// signed (none, of one sent by a wallet of a form before this one,
/// which did not keep it), what it pays to others, what back to the
/// wallet, and what it leaves; and its row of the wallet's list.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sending {
	transaction: Option<Transaction>,
	paid: u64,
	back: u64,
	fee: u64,
	row: u32,
}

/// What a row of the wallet's list is of ([`Wallet::rows`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
	/// A payment to another wallet.
	Sent,
	/// A payment to this one, by a slate that it answered.
	Received,
	/// Operations on names: a commitment, a reveal, an update, a name
	/// given to another, a commitment swept.
	Commit,
	Reveal,
	Update,
	Give,
	Sweep,
	/// What took another's place: a payment taken back, its coins back
	/// to the wallet; or the same, with a higher fee.
	Cancel,
	Bump,
}

/// How a row stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
	/// Begun and not signed; or, of what is to come to the wallet, in
	/// no block yet.
	Begun,
	/// Signed and sent, and in no block yet.
	Sent,
	/// In the block of this height.
	Confirmed(u32),
	/// Given up before it was signed, or never paid.
	Cancelled,
	/// Another took its place: that of this row.
	Replaced(u32),
	/// In a block that was taken back.
	Orphaned,
}

/// A row of the wallet's list: what the wallet did, or was paid, with
/// a number that stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
	pub number: u32,
	pub kind: Kind,
	/// What it pays, or is to be paid; and what it leaves.
	pub amount: u64,
	pub fee: u64,
	/// The slate that it began as, and the transaction that it is, if
	/// either is.
	pub slate: Option<[u8; 16]>,
	pub transaction: Option<Digest>,
	/// Of what is to be paid to the wallet: the key that it is.
	pub key: Option<u32>,
	/// Of what takes another's place: that one's row.
	pub of: Option<u32>,
	pub stage: Stage,
}

/// What a transaction that the wallet signs is to be kept as.
struct Signing {
	kind: Kind,
	paid: u64,
	back: u64,
	fee: u64,
	/// The slate that it finishes, whose row it is.
	slate: Option<[u8; 16]>,
	/// What it takes the place of: its id.
	replacing: Option<Digest>,
}

impl Signing {
	/// Of a transaction of `kind` that pays `paid` to others, and is
	/// of no slate, and takes the place of nothing.
	fn of(kind: Kind, paid: u64) -> Self {
		Self {
			kind,
			paid,
			back: 0,
			fee: 0,
			slate: None,
			replacing: None,
		}
	}
}

/// The keys that a transaction spends all that is unspent of, with the
/// positions of what they hold: what they come to, the fee, and the
/// change.
struct Chosen {
	keys: Vec<(u32, Vec<u64>)>,
	sum: u64,
	fee: u64,
	change: u64,
}

/// The wallet.
pub struct Wallet {
	/// The seed that each key is made from: in mind, and never written
	/// as it is. What is written is the secret ([`seal_secret`]).
	seed: [u8; 32],
	secret: Vec<u8>,
	/// Of a wallet made again from its phrase: how many of its keys are
	/// of the wallet that it was, as far as it has found, and a gap past
	/// them ([`GAP`]). Those sign with their highest one-time key that
	/// is left ([`Wallet::leaf`]), and are given out to be paid to no
	/// more. Nothing, of any other.
	restored_below: u32,
	keys: Vec<Key>,
	by_hash: HashMap<Digest, u32>,
	/// The outputs that are the wallet's, by their positions: with
	/// those that were spent of late, which a block taken back gives
	/// back.
	outputs: BTreeMap<u64, Owned>,
	/// The blocks that the wallet has gone through, the last of them
	/// last, and the height of that one: none, if it has gone through
	/// none.
	trail: VecDeque<Digest>,
	height: u32,
	/// The payments by slate that the wallet has begun and not
	/// finished: each by its id, with its amount and what it is to
	/// leave.
	begun: BTreeMap<[u8; 16], (u64, u64)>,
	/// The names that the wallet has to do with.
	names: BTreeMap<Name, Named>,
	/// The slates that the wallet answered, which no block has paid
	/// yet: by the key that each is to be paid to, with its amount and
	/// the height that the wallet had come to when it answered.
	answered: BTreeMap<u32, (u64, u32)>,
	/// The wallet's transactions that are in no block yet, by their
	/// ids ([`Sending`]).
	sending: BTreeMap<Digest, Sending>,
	/// What the wallet did and was paid, a row each, the first first:
	/// row `n` is at `n - 1`.
	rows: Vec<Row>,
	/// Of the last transaction signed to take another's place, while
	/// it is not known whether the node takes it: its id, and the id
	/// of the other, as that one was. (Not kept in the file.)
	replaced: Option<(Digest, Digest, Sending)>,
	/// What blocks settled of the wallet's that is not yet told of.
	/// (Not kept in the file.)
	settled: Vec<Settled>,
	/// Where it is kept: nowhere, for a wallet that is all in mind.
	kept: Option<Kept>,
}

/// Writes `row` as the wallet's file has it: its number, kind, amount
/// and fee; its slate, transaction, key and the row it is of, each
/// marked as there or not; and its stage, with its number.
fn row_bytes(bytes: &mut Vec<u8>, row: &Row) {
	bytes.extend(row.number.to_le_bytes());
	bytes.push(
		KINDS
			.iter()
			.position(|kind| *kind == row.kind)
			.expect("a kind") as u8,
	);
	bytes.extend(row.amount.to_le_bytes());
	bytes.extend(row.fee.to_le_bytes());
	bytes.push(u8::from(row.slate.is_some()));
	bytes.extend(row.slate.unwrap_or_default());
	bytes.push(u8::from(row.transaction.is_some()));
	bytes.extend(row.transaction.unwrap_or_default());
	bytes.push(u8::from(row.key.is_some()));
	bytes.extend(row.key.unwrap_or_default().to_le_bytes());
	bytes.push(u8::from(row.of.is_some()));
	bytes.extend(row.of.unwrap_or_default().to_le_bytes());
	let (stage, number) = match row.stage {
		Stage::Begun => (0, 0),
		Stage::Sent => (1, 0),
		Stage::Confirmed(height) => (2, height),
		Stage::Cancelled => (3, 0),
		Stage::Replaced(by) => (4, by),
		Stage::Orphaned => (5, 0),
	};
	bytes.push(stage);
	bytes.extend(number.to_le_bytes());
}

/// The kinds of rows, in the order of their numbers in the file.
const KINDS: [Kind; 9] = [
	Kind::Sent,
	Kind::Received,
	Kind::Commit,
	Kind::Reveal,
	Kind::Update,
	Kind::Give,
	Kind::Sweep,
	Kind::Cancel,
	Kind::Bump,
];

/// The row that `left` begins with, as [`row_bytes`] writes it: and
/// `left` after it.
fn read_row(left: &mut &[u8]) -> Option<Row> {
	fn take<const N: usize>(left: &mut &[u8]) -> Option<[u8; N]> {
		let (taken, rest) = left.split_at_checked(N)?;
		*left = rest;
		taken.try_into().ok()
	}
	fn maybe<T>(left: &mut &[u8], read: impl Fn(&mut &[u8]) -> Option<T>) -> Option<Option<T>> {
		let [there] = take(left)?;
		let value = read(left)?;
		match there {
			0 => Some(None),
			1 => Some(Some(value)),
			_ => None,
		}
	}
	let number = u32::from_le_bytes(take(left)?);
	let [kind] = take(left)?;
	let kind = *KINDS.get(usize::from(kind))?;
	let amount = u64::from_le_bytes(take(left)?);
	let fee = u64::from_le_bytes(take(left)?);
	let slate = maybe(left, take::<16>)?;
	let transaction = maybe(left, take::<32>)?;
	let key = maybe(left, |left| take(left).map(u32::from_le_bytes))?;
	let of = maybe(left, |left| take(left).map(u32::from_le_bytes))?;
	let [stage] = take(left)?;
	let number_of = u32::from_le_bytes(take(left)?);
	let stage = match stage {
		0 => Stage::Begun,
		1 => Stage::Sent,
		2 => Stage::Confirmed(number_of),
		3 => Stage::Cancelled,
		4 => Stage::Replaced(number_of),
		5 => Stage::Orphaned,
		_ => return None,
	};
	Some(Row {
		number,
		kind,
		amount,
		fee,
		slate,
		transaction,
		key,
		of,
		stage,
	})
}

/// The lowest one-time key of `used` that has not signed, if there is
/// one.
fn free(used: u16) -> Option<u32> {
	(0..1u32 << PLAIN).find(|leaf| used >> leaf & 1 == 0)
}

impl Wallet {
	/// A wallet of the seed `seed`, with one key, that has gone
	/// through no block and is kept nowhere.
	pub fn new(seed: [u8; 32]) -> Self {
		let mut wallet = Self {
			seed,
			secret: [&[0, 0][..], &seed].concat(),
			restored_below: 0,
			keys: Vec::new(),
			by_hash: HashMap::new(),
			outputs: BTreeMap::new(),
			trail: VecDeque::new(),
			height: 0,
			begun: BTreeMap::new(),
			names: BTreeMap::new(),
			answered: BTreeMap::new(),
			sending: BTreeMap::new(),
			rows: Vec::new(),
			replaced: None,
			settled: Vec::new(),
			kept: None,
		};
		wallet.current();
		wallet
	}

	/// A wallet of a phrase's `entropy`, its secret locked under
	/// `password` (none, if that is empty): with one key, that has gone
	/// through no block, and is kept nowhere.
	pub fn of_phrase(entropy: &[u8; phrase::ENTROPY_BYTES], password: &str) -> Result<Self, Error> {
		let root = Root::Phrase(*entropy);
		let mut wallet = Self::new(root.seed());
		wallet.secret = seal_secret(root, password)?;
		Ok(wallet)
	}

	/// The wallet that the file `path` is, with no password: or, if there
	/// is no such file, a new one ([`Wallet::open_with`]).
	pub fn open(path: &Path) -> Result<Self, Error> {
		Self::open_with(path, &mut |_| Ok(String::new())).map(|(wallet, _)| wallet)
	}

	/// The wallet that the file `path` is: its password asked of `ask`,
	/// if it has one. Or, if there is no such file, a new one, of a
	/// phrase of entropy that the system gives, under the password that
	/// `ask` gives for it: which is written there, and its phrase given
	/// back, to be shown once.
	pub fn open_with(
		path: &Path,
		ask: &mut dyn FnMut(Ask) -> Result<String, Error>,
	) -> Result<(Self, Option<String>), Error> {
		if path.exists() {
			let mut wallet = Self::read(path)?;
			if wallet.locked() {
				wallet.unlock(&ask(Ask::Unlock)?)?;
			}
			return Ok((wallet, None));
		}
		let entropy: [u8; phrase::ENTROPY_BYTES] = random::bytes()?;
		let mut wallet = Self::of_phrase(&entropy, &ask(Ask::New)?)?;
		wallet.keep_in(path)?;
		Ok((wallet, Some(phrase::phrase(&entropy))))
	}

	/// A wallet made again from the `entropy` of its phrase, under
	/// `password`, and kept in the file `path`, where there is none yet.
	///
	/// It has come to no block, and reads what the chain has when it
	/// first follows it ([`Wallet::scan`]): what is paid to its keys,
	/// and the names that they own, which it makes as many of as it
	/// finds paid to, and [`GAP`] more. Those keys are the wallet's that
	/// it was, and nothing in the chain says which of their one-time keys
	/// signed: so they sign from the highest down, as it signed from the
	/// lowest up ([`Wallet::leaf`]), and are not given out again.
	pub fn restore(
		path: &Path,
		entropy: &[u8; phrase::ENTROPY_BYTES],
		password: &str,
	) -> Result<Self, Error> {
		if path.exists() {
			return Err(Code::WalletExists.into());
		}
		let mut wallet = Self::of_phrase(entropy, password)?;
		wallet.keys.clear();
		wallet.by_hash.clear();
		wallet.found_up_to(GAP);
		wallet.current();
		wallet.keep_in(path)?;
		Ok(wallet)
	}

	/// Whether the wallet's secret is locked under a password.
	pub fn locked(&self) -> bool {
		locked(&self.secret)
	}

	/// Opens the wallet's secret with `password`: its keys can then be
	/// made, and sign.
	fn unlock(&mut self, password: &str) -> Result<(), Error> {
		self.seed = open_secret(&self.secret, password)?.seed();
		Ok(())
	}

	/// The wallet's phrase, if it has one, with `password`, which is held
	/// to its own if it has one: none, of a wallet made before there
	/// were phrases.
	pub fn phrase(&self, password: &str) -> Result<Option<String>, Error> {
		Ok(match open_secret(&self.secret, password)? {
			Root::Phrase(entropy) => Some(phrase::phrase(&entropy)),
			Root::Seed(_) => None,
		})
	}

	/// Locks the wallet's secret under `new`, where it was under `old`
	/// (either of which may be nothing, for no password): and keeps it.
	pub fn set_password(&mut self, old: &str, new: &str) -> Result<(), Error> {
		let root = open_secret(&self.secret, old)?;
		let was = std::mem::replace(&mut self.secret, seal_secret(root, new)?);
		if let Err(err) = self.save() {
			self.secret = was;
			return Err(err);
		}
		Ok(())
	}

	/// The one-time key that the key of the number `key` is to sign with
	/// next, if it has one left: the lowest, of a key of the wallet's own
	/// making. Of a key that it found again when it was made again from
	/// its phrase, the highest: the wallet that the phrase was of signed
	/// from the lowest up, and nothing in the chain says which, so the
	/// two meet only if the key signs more than sixteen times between
	/// them.
	fn leaf(&self, key: u32) -> Option<u32> {
		Self::leaf_of(self.keys[key as usize].used, key < self.restored_below)
	}

	/// The same, of a key that has signed with `used`, and is or is not
	/// one that was found again.
	fn leaf_of(used: u16, found: bool) -> Option<u32> {
		match found {
			true => (0..1u32 << PLAIN).rev().find(|leaf| used >> leaf & 1 == 0),
			false => free(used),
		}
	}

	/// Of a wallet made again from its phrase: has it have its keys up to
	/// the number `below`, at the least, each of the wallet that it was,
	/// and given out no more.
	fn found_up_to(&mut self, below: u32) {
		while (self.keys.len() as u32) < below {
			self.derive();
		}
		self.restored_below = self.restored_below.max(below);
		for key in &mut self.keys[..below as usize] {
			key.paid = true;
		}
	}

	/// Something was found paid to the key `key`, or owned by it: of a
	/// wallet made again from its phrase, if it is one of the wallet that
	/// it was, the keys past it are looked for too.
	fn found(&mut self, key: u32) {
		if key < self.restored_below {
			self.found_up_to(key + 1 + GAP);
		}
	}

	/// The secret that the key of the number `number` is made from.
	fn secret(&self, number: u32) -> Secret {
		let of = [KEY_LABEL, &self.seed[..], &number.to_le_bytes()].concat();
		Secret::new(&blake3::hash(&of), PLAIN)
	}

	/// Makes the next key.
	fn derive(&mut self) {
		let number = self.keys.len() as u32;
		let public = self.secret(number).public();
		let hash = public.hash();
		self.by_hash.insert(hash, number);
		self.keys.push(Key {
			public,
			hash,
			used: 0,
			paid: false,
		});
	}

	/// The number of the current key: the first that nothing was ever
	/// paid to, which is made if there is none.
	fn current(&mut self) -> u32 {
		if self.keys.last().is_none_or(|key| key.paid) {
			self.derive();
		}
		let first = self.keys.iter().position(|key| !key.paid);
		first.expect("a key that was just made") as u32
	}

	/// The hash of the current key: what the wallet is paid to.
	pub fn address(&mut self) -> Digest {
		let current = self.current();
		self.keys[current as usize].hash
	}

	/// How many keys the wallet has made.
	pub fn keys(&self) -> usize {
		self.keys.len()
	}

	/// The outputs that are the wallet's, by their positions: those
	/// that are unspent, those that a transaction of its own spends,
	/// and those that a block spent of late.
	pub fn outputs(&self) -> impl Iterator<Item = (u64, &Owned)> + '_ {
		self.outputs
			.iter()
			.map(|(position, owned)| (*position, owned))
	}

	/// What the wallet has, in sum.
	pub fn balance(&self) -> Balance {
		let mut balance = Balance::default();
		for owned in self.outputs.values() {
			match owned.state {
				State::Unspent => {
					balance.spendable += owned.amount;
					balance.outputs += 1;
				}
				State::Sent(_) => balance.locked += owned.amount,
				State::Spent(_) => {}
			}
		}
		for sending in self.sending.values() {
			balance.pending += sending.back;
		}
		for (amount, _) in self.answered.values() {
			balance.unverified += amount;
		}
		balance
	}

	/// What blocks settled of the wallet's since this was last asked:
	/// slates that it answered, paid, and its transactions, in blocks.
	pub fn take_settled(&mut self) -> Vec<Settled> {
		std::mem::take(&mut self.settled)
	}

	/// The blocks that the wallet has gone through and remembers,
	/// the last of them last, and the height of that one: for
	/// whoever copies out of the chain what the wallet is to follow
	/// ([`Chain::seen`]).
	pub fn trail(&self) -> (u32, Vec<Digest>) {
		(self.height, self.trail.iter().copied().collect())
	}

	/// The ids of the transactions of the wallet's that are in no
	/// block yet, as far as the wallet knows: those that spend what
	/// it holds as sent.
	pub fn sent(&self) -> Vec<Digest> {
		let sent = |owned: &Owned| match owned.state {
			State::Sent(id) => Some(id),
			_ => None,
		};
		let mut ids: Vec<Digest> = self.outputs.values().filter_map(sent).collect();
		ids.sort();
		ids.dedup();
		ids
	}

	/// The height of the last block that the wallet has gone through,
	/// and its id: none, if it has gone through none.
	pub fn at(&self) -> Option<(u32, Digest)> {
		self.trail.back().map(|id| (self.height, *id))
	}

	/// Goes through the block of `body` at the height `height`, whose
	/// id is `id`, when the next position before it is `next`: what it
	/// pays to the wallet's keys is the wallet's, and what it takes
	/// out of what the wallet has is spent.
	fn take(&mut self, height: u32, id: Digest, body: &Body, next: u64) {
		for spent in &body.spent {
			let Some(owned) = self.outputs.get_mut(spent) else {
				continue;
			};
			let was = std::mem::replace(&mut owned.state, State::Spent(height));
			// A transaction of the wallet's that it was sending is in
			// this block.
			if let State::Sent(sent) = was
				&& let Some(sending) = self.sending.remove(&sent)
			{
				self.settled.push(Settled::Sent(sent, sending.paid, height));
				self.staged(sending.row, Stage::Confirmed(height));
			}
		}
		for (position, output) in (next..).zip(&body.made) {
			// A commitment to a name is an output too, of no amount,
			// and has a position: which, of one of the wallet's own,
			// is where it is to be revealed from.
			if output.amount == 0 {
				self.committed(&output.key, position, height);
				continue;
			}
			if let Some(key) = self.by_hash.get(&output.key) {
				let owned = Owned {
					amount: output.amount,
					memo: output.memo,
					made: height,
					key: *key,
					state: State::Unspent,
				};
				let key = *key;
				self.outputs.insert(position, owned);
				self.keys[key as usize].paid = true;
				// A slate that it answered, paid.
				if self.answered.remove(&key).is_some() {
					self.settled.push(Settled::Received(output.amount, height));
					let row = self
						.rows
						.iter()
						.rev()
						.find(|row| row.key == Some(key) && row.stage == Stage::Begun);
					if let Some(row) = row.map(|row| row.number) {
						self.staged(row, Stage::Confirmed(height));
					}
				}
				self.found(key);
			}
		}
		for (_, record) in &body.named {
			self.owned(record);
		}
		self.trail.push_back(id);
		self.height = height;
		while self.trail.len() > TRAIL {
			self.trail.pop_front();
		}
		// What was spent longer ago than can be taken back is kept no
		// longer.
		let kept = height.saturating_sub(TRAIL as u32);
		self.outputs
			.retain(|_, owned| !matches!(owned.state, State::Spent(spent) if spent <= kept));
	}

	/// Takes back the last block that the wallet went through: what
	/// it paid the wallet is not there, and what it spent is unspent.
	fn back(&mut self) {
		let height = self.height;
		for named in self.names.values_mut() {
			if named.committed.is_some_and(|(_, made)| made == height) {
				named.committed = None;
			}
		}
		self.outputs.retain(|_, owned| owned.made != height);
		for owned in self.outputs.values_mut() {
			if owned.state == State::Spent(height) {
				owned.state = State::Unspent;
			}
		}
		for row in &mut self.rows {
			if row.stage == Stage::Confirmed(height) {
				row.stage = Stage::Orphaned;
			}
		}
		self.trail.pop_back();
		self.height = height.saturating_sub(1);
	}

	/// The commitment `commit`, which the block of the height
	/// `height` made at `position`: if it is the wallet's commitment
	/// to a name, that is where it lies.
	fn committed(&mut self, commit: &Digest, position: u64, height: u32) {
		let own = |named: &&Named| self.commitment(named) == *commit;
		let name = self.names.values().find(own).map(|named| named.name);
		if let Some(named) = name.and_then(|name| self.names.get_mut(&name)) {
			named.committed = Some((position, height));
		}
	}

	/// The record `record`, which a block gave a name: if its owner
	/// is a key of the wallet's, the name is one that the wallet has
	/// to do with, and that key is never what the wallet is paid to.
	fn owned(&mut self, record: &Record) {
		let Some(key) = self.by_hash.get(&record.owner).copied() else {
			return;
		};
		self.keys[key as usize].paid = true;
		self.found(key);
		let named = Named {
			name: record.name,
			key,
			value: record.value,
			committed: None,
		};
		self.names.entry(record.name).or_insert(named);
	}

	/// Reads every output that `chain` has, and takes for the wallet's
	/// own each that is paid to one of its keys: all that it had of
	/// outputs before is let go. It reads every name too, and has to
	/// do with each that a key of its own owns: and finds where its
	/// commitments lie. It has then come to the chain's last block.
	/// How many outputs it found is given.
	///
	/// An output says what it is paid to only by its commitment, which
	/// is of the key's hash and the amount: so each output is tried
	/// against each key. A wallet of many keys on a chain of many
	/// outputs is long about it. A wallet made again from its phrase
	/// makes more keys as it finds what is paid to those it has
	/// ([`GAP`]), and reads again until it makes no more.
	pub fn scan(&mut self, chain: &impl Followed) -> usize {
		loop {
			let keys = self.keys.len();
			let found = self.scan_once(chain);
			if self.keys.len() == keys {
				return found;
			}
		}
	}

	/// Reads every output and name that `chain` has, once, with the
	/// keys that the wallet has ([`Wallet::scan`]).
	fn scan_once(&mut self, chain: &impl Followed) -> usize {
		/// How many positions are read at a time.
		const AT_ONCE: u64 = 1 << 12;
		self.outputs.clear();
		let mut commits: HashMap<Digest, Name> = HashMap::new();
		for named in self.names.values_mut() {
			named.committed = None;
		}
		for named in self.names.values() {
			commits.insert(self.commitment(named), named.name);
		}
		let outputs = chain.outputs();
		let mut from = 0;
		while from < outputs.next() {
			for (position, record) in outputs.range(from, from + AT_ONCE) {
				// A commitment to a name is of no amount.
				let commit = commits
					.get(&record.commitment)
					.filter(|_| record.amount == 0);
				if let Some(named) = commit.and_then(|name| self.names.get_mut(name)) {
					named.committed = Some((position, record.made));
				}
				let own =
					|key: &&Key| payment::commitment(&key.hash, record.amount) == record.commitment;
				let paid = Some(()).filter(|()| record.amount > 0);
				let Some(key) = paid.and_then(|()| self.keys.iter().position(|key| own(&key)))
				else {
					continue;
				};
				let owned = Owned {
					amount: record.amount,
					memo: record.memo,
					made: record.made,
					key: key as u32,
					state: State::Unspent,
				};
				self.outputs.insert(position, owned);
				self.keys[key].paid = true;
				self.found(key as u32);
			}
			from += AT_ONCE;
		}
		let mut records = Vec::new();
		let own = &mut |_, record: Record| {
			if self.by_hash.contains_key(&record.owner) {
				records.push(record);
			}
		};
		chain.names().each(0, u128::MAX, own);
		records.iter().for_each(|record| self.owned(record));
		self.trail = VecDeque::from([chain.best()]);
		self.height = chain.height();
		self.current();
		self.outputs.len()
	}

	/// Comes to the last block of `chain`: by taking back the blocks
	/// that it went through and that are not of the chain, and going
	/// through those of the chain that it has not; or, where it cannot,
	/// by reading every output ([`Wallet::scan`]). A wallet that has
	/// gone through no block begins at the chain's last, with nothing
	/// before it: it is new, and nothing was paid to it.
	///
	/// What the wallet sent stays sent until a block has it, or it is
	/// taken back ([`Wallet::cancel`]): whether a pool holds it or not.
	///
	/// Whether anything of the wallet is other than it was is given:
	/// which is then to be kept ([`Wallet::save`]).
	pub fn follow(&mut self, chain: &impl Followed) -> bool {
		let kept = |wallet: &Self| (wallet.at(), wallet.outputs.clone(), wallet.keys.clone());
		let more = |wallet: &Self| {
			(
				wallet.answered.clone(),
				wallet.sending.clone(),
				wallet.rows.clone(),
			)
		};
		let before = (kept(self), self.names.clone(), more(self));
		// A wallet that has gone through no block begins at the chain's
		// last: new, there is nothing before it, and made again from its
		// phrase, it reads all that the chain has.
		if self.trail.is_empty() && self.restored_below > 0 {
			self.scan(chain);
		}
		if self.trail.is_empty() {
			self.trail = VecDeque::from([chain.best()]);
			self.height = chain.height();
		}
		// Back to a block that the chain has.
		while self
			.trail
			.back()
			.is_some_and(|id| chain.at(self.height) != Some(*id))
		{
			self.back();
		}
		// And on: by the blocks, each with the position that its
		// first output took, if they are all had.
		let mut whole = !self.trail.is_empty();
		while whole && self.height < chain.height() {
			let height = self.height + 1;
			let block = chain.at(height).and_then(|id| {
				let (body, next) = (chain.body(&id)?, chain.next_before(height)?);
				Some((id, body, next))
			});
			match block {
				Some((id, body, next)) => self.take(height, id, &body, next),
				None => whole = false,
			}
		}
		if !whole {
			self.scan(chain);
		}
		self.forget_settled();
		self.current();
		before != (kept(self), self.names.clone(), more(self))
	}

	/// Lets go of what is no longer coming: the transactions that the
	/// wallet was sending of which no output is sent any longer, and
	/// the slates that it answered too long ago to be paid.
	fn forget_settled(&mut self) {
		let outputs = &self.outputs;
		let sent = |id: &Digest| {
			outputs
				.values()
				.any(|owned| owned.state == State::Sent(*id))
		};
		self.sending.retain(|id, _| sent(id));
		let height = self.height;
		let late: Vec<u32> = self
			.answered
			.iter()
			.filter(|(_, (_, at))| height.saturating_sub(*at) >= ANSWERED_FOR)
			.map(|(key, _)| *key)
			.collect();
		for key in late {
			self.answered.remove(&key);
			self.unexpected(key);
		}
	}

	/// The row of what was to be paid to the key `key`, and is not:
	/// given up.
	fn unexpected(&mut self, key: u32) {
		let row = self
			.rows
			.iter()
			.rev()
			.find(|row| row.key == Some(key) && row.stage == Stage::Begun);
		if let Some(row) = row.map(|row| row.number) {
			self.staged(row, Stage::Cancelled);
		}
	}

	/// Has the row `number` stand at `stage`.
	fn staged(&mut self, number: u32, stage: Stage) {
		if let Some(row) = number
			.checked_sub(1)
			.and_then(|at| self.rows.get_mut(at as usize))
		{
			row.stage = stage;
		}
	}

	/// A new row, of `kind`, standing at `stage`: its number is given.
	fn row(&mut self, kind: Kind, amount: u64, fee: u64, stage: Stage) -> u32 {
		let number = self.rows.len() as u32 + 1;
		self.rows.push(Row {
			number,
			kind,
			amount,
			fee,
			slate: None,
			transaction: None,
			key: None,
			of: None,
			stage,
		});
		number
	}

	/// What the wallet did and was paid, a row each, the first first.
	pub fn rows(&self) -> &[Row] {
		&self.rows
	}

	/// The row of the slate `id`.
	fn row_of_slate(&self, id: &[u8; 16]) -> Option<u32> {
		self.rows
			.iter()
			.rev()
			.find(|row| row.slate == Some(*id))
			.map(|row| row.number)
	}

	/// Begins a payment by slate: of `amount`, leaving `fee`, which is
	/// had in all now, of what the wallet would spend for it now. The
	/// wallet has that much to spend, though nothing is set aside for
	/// it: and remembers that it began this, to finish it once.
	pub fn begin(&mut self, amount: u64, fee: Fee) -> Result<Slate, Unable> {
		if amount == 0 {
			return Err(Unable::Amount);
		}
		let fee = self.choose(amount, 1, 0, fee)?.fee;
		let random = platform::seed().map_err(|_| Unable::Unkept)?;
		let mut id = [0; 16];
		id.copy_from_slice(&random[..16]);
		let was = self.rows.len();
		self.begun.insert(id, (amount, fee));
		let row = self.row(Kind::Sent, amount, fee, Stage::Begun);
		self.rows[row as usize - 1].slate = Some(id);
		if self.save().is_err() {
			self.begun.remove(&id);
			self.rows.truncate(was);
			return Err(Unable::Unkept);
		}
		Ok(Slate {
			id,
			amount,
			fee,
			to: None,
		})
	}

	/// Answers a slate that another wallet began: with the hash of
	/// this wallet's current key, which is then held to be paid to,
	/// so that the next thing is paid to another.
	pub fn answer(&mut self, slate: &Slate) -> Result<Slate, Unable> {
		if slate.to.is_some() {
			return Err(Unable::Answered);
		}
		if slate.amount == 0 {
			return Err(Unable::Amount);
		}
		let current = self.current() as usize;
		self.keys[current].paid = true;
		let answered = (slate.amount, self.height);
		self.answered.insert(current as u32, answered);
		let was = self.rows.len();
		let row = self.row(Kind::Received, slate.amount, slate.fee, Stage::Begun);
		self.rows[row as usize - 1].key = Some(current as u32);
		self.rows[row as usize - 1].slate = Some(slate.id);
		if self.save().is_err() {
			self.keys[current].paid = false;
			self.answered.remove(&(current as u32));
			self.rows.truncate(was);
			return Err(Unable::Unkept);
		}
		Ok(Slate {
			to: Some(self.keys[current].hash),
			..*slate
		})
	}

	/// Finishes a payment by slate, which is answered: a transaction
	/// that pays what the answer says ([`Wallet::pay`]). The slate is
	/// one that this wallet began and has not finished, of the amount
	/// and the fee that it began it with: and is then finished, so
	/// that the answer pays once. If the node does not take the
	/// transaction, the slate is to be begun again as it was
	/// ([`Wallet::reopen`]).
	pub fn finish(&mut self, slate: &Slate) -> Result<Transaction, Unable> {
		let to = slate.to.ok_or(Unable::Unanswered)?;
		let begun = *self.begun.get(&slate.id).ok_or(Unable::Unknown)?;
		if begun != (slate.amount, slate.fee) {
			return Err(Unable::Changed);
		}
		// Finished, in the same writing of the file that keeps what
		// it spends as sent.
		self.begun.remove(&slate.id);
		let paid = Output {
			key: to,
			amount: slate.amount,
			memo: [0; MEMO],
		};
		let signing = Signing {
			kind: Kind::Sent,
			paid: slate.amount,
			back: 0,
			fee: slate.fee,
			slate: Some(slate.id),
			replacing: None,
		};
		let paid = self.spend(vec![paid], Vec::new(), Fee::Total(slate.fee), signing);
		if paid.is_err() {
			self.begun.insert(slate.id, begun);
		}
		paid
	}

	/// Has `slate` be one that the wallet began and has not finished:
	/// as when the transaction that finished it was not taken, and
	/// what it spent is the wallet's again ([`Wallet::release`]).
	pub fn reopen(&mut self, slate: &Slate) {
		self.begun.insert(slate.id, (slate.amount, slate.fee));
		if let Some(row) = self.row_of_slate(&slate.id) {
			let row = &mut self.rows[row as usize - 1];
			(row.transaction, row.stage) = (None, Stage::Begun);
		}
	}

	/// How many payments by slate the wallet has begun and not
	/// finished.
	pub fn begun(&self) -> usize {
		self.begun.len()
	}

	/// Forgets the payment by slate `id`, which was begun and is not
	/// to be finished: as one that was given up.
	pub fn abandon(&mut self, id: &[u8; 16]) {
		if self.begun.remove(id).is_some() {
			if let Some(row) = self.row_of_slate(id) {
				self.staged(row, Stage::Cancelled);
			}
			let _ = self.save();
		}
	}

	/// The wallet's key that signs on the message layer, of its seed: the
	/// same for a wallet made again from the seed ([`crate::sealed`]).
	pub fn identity(&self) -> mldsa::SecretKey {
		sealed::identity(&self.seed)
	}

	/// A transaction that pays `amount` to `to`, which is the hash of
	/// a key or the root of a policy, and leaves `fee` for whoever
	/// mines it: signed ([`Wallet::spend`]).
	pub fn pay(&mut self, to: &Digest, amount: u64, fee: Fee) -> Result<Transaction, Unable> {
		if amount == 0 {
			return Err(Unable::Amount);
		}
		let paid = Output {
			key: *to,
			amount,
			memo: [0; MEMO],
		};
		self.spend(vec![paid], Vec::new(), fee, Signing::of(Kind::Sent, amount))
	}

	/// The keys whose outputs a transaction that makes `outputs`
	/// outputs of `made` in all (and change, if any), with operations
	/// that weigh `operations`, and leaving `fee`, is to spend all that
	/// is unspent of: as many as it must, and one at the least, those
	/// that hold the most first, of those that have a one-time key left
	/// to sign with. Change of less than the least output is left with
	/// the fee.
	fn choose(
		&self,
		made: u64,
		outputs: usize,
		operations: u64,
		fee: Fee,
	) -> Result<Chosen, Unable> {
		let mut held: BTreeMap<u32, (u64, Vec<u64>)> = BTreeMap::new();
		for (position, owned) in &self.outputs {
			let signs = free(self.keys[owned.key as usize].used).is_some();
			if owned.state == State::Unspent && signs {
				let of_key = held.entry(owned.key).or_default();
				of_key.0 = of_key.0.saturating_add(owned.amount);
				of_key.1.push(*position);
			}
		}
		let all: u64 = held
			.values()
			.fold(0, |all, (sum, _)| all.saturating_add(*sum));
		let mut by_sum: Vec<(u32, u64, Vec<u64>)> = held
			.into_iter()
			.map(|(key, (sum, positions))| (key, sum, positions))
			.collect();
		by_sum.sort_by_key(|(key, sum, _)| (std::cmp::Reverse(*sum), *key));
		// What it leaves, of so many inputs, with change or without.
		let weights = Weights::DEFAULT;
		let leaves = |inputs: usize, change: bool| {
			fee.of(weights.of(inputs, outputs + usize::from(change)) + operations)
		};
		let needs = |inputs: usize, change: bool| made.checked_add(leaves(inputs, change));
		let (mut keys, mut sum, mut inputs) = (Vec::new(), 0u64, 0);
		for (key, of_key, positions) in by_sum {
			if !keys.is_empty() && needs(inputs, true).is_some_and(|needed| sum >= needed) {
				break;
			}
			sum = sum.saturating_add(of_key);
			inputs += positions.len();
			keys.push((key, positions));
		}
		if keys.is_empty() {
			return Err(Unable::Short(all));
		}
		let with = needs(inputs, true).ok_or(Unable::Amount)?;
		if sum >= with && sum - with >= DUST {
			let fee = leaves(inputs, true);
			return Ok(Chosen {
				keys,
				sum,
				fee,
				change: sum - with,
			});
		}
		// None: what is over is left too.
		let without = needs(inputs, false).ok_or(Unable::Amount)?;
		if sum < without {
			return Err(Unable::Short(all));
		}
		Ok(Chosen {
			keys,
			sum,
			fee: sum - made,
			change: 0,
		})
	}

	/// A transaction that makes `outputs`, has the operations
	/// `operations` and leaves `fee` for whoever mines it: signed. It
	/// spends all that is unspent of the keys that [`Wallet::choose`]
	/// chooses, each by one signature of a one-time key that has not
	/// signed: and pays what is over to the current key. What it spends
	/// is kept as sent, and it is kept as `signing` says
	/// ([`Wallet::signed`]).
	fn spend(
		&mut self,
		mut outputs: Vec<Output>,
		operations: Vec<Op>,
		fee: Fee,
		mut signing: Signing,
	) -> Result<Transaction, Unable> {
		let made = outputs
			.iter()
			.try_fold(0u64, |sum, output| sum.checked_add(output.amount))
			.ok_or(Unable::Amount)?;
		let weighs: u64 = operations
			.iter()
			.map(|operation| Weights::DEFAULT.of_operation(operation))
			.sum();
		let chosen = self.choose(made, outputs.len(), weighs, fee)?;
		// What it makes besides: the rest, to the current key.
		if chosen.change > 0 {
			let current = self.current();
			outputs.push(Output {
				key: self.keys[current as usize].hash,
				amount: chosen.change,
				memo: [0; MEMO],
			});
		}
		let mut spends: Vec<(u64, u32)> = chosen
			.keys
			.iter()
			.flat_map(|(key, positions)| positions.iter().map(|position| (*position, *key)))
			.collect();
		spends.sort();
		debug_assert_eq!(chosen.sum, made + chosen.fee + chosen.change);
		(signing.back, signing.fee) = (chosen.change, chosen.fee);
		self.signed(spends, outputs, operations, signing)
	}

	/// Signs a transaction that spends what the wallet holds at the
	/// positions of `spends`, each with the key that holds it, makes
	/// `outputs` and has `operations`: and keeps it as `signing` says,
	/// with what it spends as sent, in the row that it is of. A
	/// one-time key of each key that it draws on is kept as used, and
	/// the file written, before the transaction is given: if the file
	/// cannot be written, nothing is given, and the wallet is as it
	/// was. An update of a name whose signature is not yet made is
	/// signed by the key that it names, with the one-time key that it
	/// says, which is kept as used already.
	fn signed(
		&mut self,
		spends: Vec<(u64, u32)>,
		outputs: Vec<Output>,
		mut operations: Vec<Op>,
		signing: Signing,
	) -> Result<Transaction, Unable> {
		let commitment = |(position, key): &(u64, u32)| {
			let amount = self.outputs[position].amount;
			(
				payment::commitment(&self.keys[*key as usize].hash, amount),
				*position,
			)
		};
		let named: Vec<(Digest, u64)> = spends.iter().map(commitment).collect();
		let id = Transaction::id_with(&named, &outputs, &operations);
		let was = (
			self.keys.clone(),
			self.outputs.clone(),
			self.sending.clone(),
			self.rows.clone(),
		);
		let mut leaves = HashMap::new();
		for (_, key) in &spends {
			if leaves.contains_key(key) {
				continue;
			}
			let of_key = &self.keys[*key as usize];
			let Some(leaf) = Self::leaf_of(of_key.used, *key < self.restored_below) else {
				(self.keys, self.outputs, self.sending, self.rows) = was;
				return Err(Unable::Worn);
			};
			self.keys[*key as usize].used |= 1 << leaf;
			leaves.insert(*key, leaf);
		}
		for (position, _) in &spends {
			if let Some(owned) = self.outputs.get_mut(position) {
				owned.state = State::Sent(id);
			}
		}
		let signatures: HashMap<u32, _> = leaves
			.iter()
			.map(|(key, leaf)| (*key, self.secret(*key).sign(*leaf, &id)))
			.collect();
		for operation in &mut operations {
			if let Op::Update {
				record,
				key,
				signature,
			} = operation && signature.chains.is_empty()
				&& let Some(signer) = self.by_hash.get(&key.hash()).copied()
			{
				*signature = self.secret(signer).sign(signature.leaf, &record.to_sign());
			}
		}
		let input = |(position, key): &(u64, u32)| Input {
			key: self.keys[*key as usize].public,
			amount: self.outputs[position].amount,
			position: *position,
			signature: signatures[key].clone(),
		};
		let transaction = Transaction {
			inputs: spends.iter().map(input).collect(),
			outputs,
			operations,
			..Transaction::default()
		};
		// Its row: that of the slate it finishes, or a new one.
		let row = match signing.slate.and_then(|slate| self.row_of_slate(&slate)) {
			Some(row) => row,
			None => {
				let row = self.row(signing.kind, signing.paid, signing.fee, Stage::Sent);
				self.rows[row as usize - 1].slate = signing.slate;
				row
			}
		};
		self.replaced = None;
		if let Some(old) = signing.replacing
			&& let Some(replaced) = self.sending.remove(&old)
		{
			self.staged(replaced.row, Stage::Replaced(row));
			self.rows[row as usize - 1].of = Some(replaced.row);
			self.replaced = Some((id, old, replaced));
		}
		let kept = &mut self.rows[row as usize - 1];
		(kept.transaction, kept.stage, kept.fee) = (Some(id), Stage::Sent, signing.fee);
		let sending = Sending {
			transaction: Some(transaction.clone()),
			paid: signing.paid,
			back: signing.back,
			fee: signing.fee,
			row,
		};
		self.sending.insert(id, sending);
		if self.save().is_err() {
			(self.keys, self.outputs, self.sending, self.rows) = was;
			return Err(Unable::Unkept);
		}
		Ok(transaction)
	}

	/// The row `number`, or that of the transaction or slate whose id
	/// begins with the digits `said` (enough of them to be no other's).
	pub fn row_said(&self, said: &str) -> Option<Row> {
		if let Ok(number) = said.parse::<u32>()
			&& let Some(row) = number
				.checked_sub(1)
				.and_then(|at| self.rows.get(at as usize))
		{
			return Some(*row);
		}
		let said = said.to_ascii_lowercase();
		if said.len() < 4 || !said.bytes().all(|byte| byte.is_ascii_hexdigit()) {
			return None;
		}
		let hex = |bytes: &[u8]| {
			bytes
				.iter()
				.map(|byte| format!("{:02x}", byte))
				.collect::<String>()
		};
		let of = |row: &&Row| {
			row.transaction
				.is_some_and(|id| hex(&id).starts_with(&said))
				|| row.slate.is_some_and(|id| hex(&id).starts_with(&said))
		};
		let mut fits = self.rows.iter().filter(of);
		let row = fits.next()?;
		fits.next().is_none().then_some(*row)
	}

	/// The transactions of the wallet's that are in no block yet, as
	/// they were signed: to be given to the pool again, as when the node
	/// starts.
	pub fn unconfirmed(&self) -> Vec<Transaction> {
		self.sending
			.values()
			.filter_map(|sending| sending.transaction.clone())
			.collect()
	}

	/// The transaction of the row `number`, as it was signed, to be
	/// sent again: it is in no block yet.
	pub fn resend(&self, number: u32) -> Result<Transaction, Unable> {
		let (_, sending) = self.sending_of(number)?;
		sending.transaction.clone().ok_or(Unable::Forgotten)
	}

	/// The transaction in no block yet of the row `number`, and its id.
	fn sending_of(&self, number: u32) -> Result<(Digest, &Sending), Unable> {
		let row = number
			.checked_sub(1)
			.and_then(|at| self.rows.get(at as usize))
			.ok_or(Unable::Unpending)?;
		match row.stage {
			Stage::Confirmed(_) => return Err(Unable::Landed),
			Stage::Sent => {}
			_ => return Err(Unable::Unpending),
		}
		let id = row.transaction.ok_or(Unable::Unpending)?;
		let sending = self.sending.get(&id).ok_or(Unable::Unpending)?;
		Ok((id, sending))
	}

	/// The least that what takes the place of a transaction that left
	/// `fee` pays, if it weighs `weight`: as the pool asks.
	fn replacing(fee: u64, weight: u64) -> u64 {
		fee.saturating_add(REPLACEMENT_FEE_PER_UNIT.saturating_mul(weight))
	}

	/// The fee for what takes the place of another, at `fee` (the least
	/// that it may be, if none is said), of `weight`.
	fn fee_replacing(fee: Option<Fee>, least: u64, weight: u64) -> Result<u64, Unable> {
		let fee = match fee {
			None => least,
			Some(Fee::Total(fee)) => fee,
			Some(Fee::PerUnit(rate)) => least.max(rate.saturating_mul(weight)),
		};
		match fee < least {
			true => Err(Unable::Fee { min: least }),
			false => Ok(fee),
		}
	}

	/// The same payment as that of the row `number`, which is in no
	/// block yet, leaving `fee` (by default, the least that takes its
	/// place: its own fee and the increment for its weight), the more
	/// of it taken from its change: signed anew, with a one-time key of
	/// each key that it spends that has not signed, to take its place.
	/// Change that would be less than the least output is left too.
	pub fn bump(&mut self, number: u32, fee: Option<Fee>) -> Result<Transaction, Unable> {
		let (id, sending) = self.sending_of(number)?;
		let sending = sending.clone();
		let sent = sending.transaction.clone().ok_or(Unable::Forgotten)?;
		let weight = Weights::DEFAULT.weigh(&sent);
		let least = Self::replacing(sending.fee, weight);
		let fee = Self::fee_replacing(fee, least, weight)?;
		// The change: what it pays back to a key of the wallet's.
		let mine = |output: &Output| self.by_hash.contains_key(&output.key);
		let at = sent
			.outputs
			.iter()
			.rposition(mine)
			.filter(|_| sending.back > 0);
		let at = at.ok_or(Unable::NoChange)?;
		let more = fee - sending.fee;
		let mut outputs = sent.outputs.clone();
		let have = outputs[at].amount;
		let (fee, back) = match have.checked_sub(more) {
			Some(left) if left >= DUST => {
				outputs[at].amount = left;
				(fee, left)
			}
			Some(_) => {
				outputs.remove(at);
				(sending.fee + have, 0)
			}
			None => return Err(Unable::Short(have + sending.fee)),
		};
		let spends = self.spends_of(&id)?;
		let signing = Signing {
			kind: Kind::Bump,
			paid: sending.paid,
			back,
			fee,
			slate: None,
			replacing: Some(id),
		};
		self.signed(spends, outputs, sent.operations.clone(), signing)
	}

	/// Has the transaction `id`, which was signed to take another's
	/// place and which the node did not take, be given up: and the other
	/// be sent again, as it was. The one-time keys that signed it are
	/// used all the same.
	pub fn unreplace(&mut self, id: &Digest) {
		let Some((new, old, sending)) = self.replaced.take().filter(|(new, _, _)| new == id) else {
			return;
		};
		for owned in self.outputs.values_mut() {
			if owned.state == State::Sent(new) {
				owned.state = State::Sent(old);
			}
		}
		if let Some(gone) = self.sending.remove(&new) {
			self.staged(gone.row, Stage::Cancelled);
		}
		self.staged(sending.row, Stage::Sent);
		self.sending.insert(old, sending);
		let _ = self.save();
	}

	/// What the transaction `id` spends: each position, with the key
	/// that holds it.
	fn spends_of(&self, id: &Digest) -> Result<Vec<(u64, u32)>, Unable> {
		let spends: Vec<(u64, u32)> = self
			.outputs
			.iter()
			.filter(|(_, owned)| owned.state == State::Sent(*id))
			.map(|(position, owned)| (*position, owned.key))
			.collect();
		match spends.is_empty() {
			true => Err(Unable::Landed),
			false => Ok(spends),
		}
	}

	/// Takes back what the row `number` is, if it can be. A payment
	/// begun and not signed is given up. One that was to be paid to the
	/// wallet is waited for no longer. A transaction that is in no
	/// block yet has another take its place, which spends the same and
	/// pays it all back to the wallet, leaving `fee` (by default, the
	/// least that takes its place), signed anew. What a block has is
	/// not to be taken back.
	pub fn cancel(&mut self, number: u32, fee: Option<Fee>) -> Result<Option<Transaction>, Unable> {
		let row = *number
			.checked_sub(1)
			.and_then(|at| self.rows.get(at as usize))
			.ok_or(Unable::Unpending)?;
		match (row.kind, row.stage) {
			(_, Stage::Confirmed(_)) => Err(Unable::Landed),
			(Kind::Received, Stage::Begun) => {
				let key = row.key.ok_or(Unable::Unpending)?;
				let was = (self.answered.clone(), self.rows.clone());
				self.answered.remove(&key);
				self.unexpected(key);
				if self.save().is_err() {
					(self.answered, self.rows) = was;
					return Err(Unable::Unkept);
				}
				Ok(None)
			}
			(_, Stage::Begun) => {
				let slate = row.slate.ok_or(Unable::Unpending)?;
				if !self.begun.contains_key(&slate) {
					return Err(Unable::Unpending);
				}
				self.abandon(&slate);
				Ok(None)
			}
			(_, Stage::Sent) => {
				let (id, sending) = self.sending_of(number)?;
				let sending = sending.clone();
				let spends = self.spends_of(&id)?;
				let weight = Weights::DEFAULT.of(spends.len(), 1);
				let least = Self::replacing(sending.fee, weight);
				let fee = Self::fee_replacing(fee, least, weight)?;
				let total: u64 = spends
					.iter()
					.map(|(position, _)| self.outputs[position].amount)
					.sum();
				let back = total.checked_sub(fee).filter(|back| *back >= DUST);
				let back = back.ok_or(Unable::Short(total))?;
				let current = self.reserve();
				let output = Output {
					key: self.keys[current as usize].hash,
					amount: back,
					memo: [0; MEMO],
				};
				let signing = Signing {
					kind: Kind::Cancel,
					paid: 0,
					back,
					fee,
					slate: None,
					replacing: Some(id),
				};
				let made = self.signed(spends, vec![output], Vec::new(), signing);
				if made.is_err() {
					self.keys[current as usize].paid = false;
				}
				made.map(Some)
			}
			_ => Err(Unable::Unpending),
		}
	}

	/// Holds the current key for something other than being paid:
	/// the next thing is paid to another. Its number is given.
	fn reserve(&mut self) -> u32 {
		let key = self.current();
		self.keys[key as usize].paid = true;
		key
	}

	/// A key of the wallet's that is held to be one of a policy's:
	/// its hash. It is kept as held before it is given.
	pub fn hold(&mut self) -> Result<Digest, Unable> {
		let key = self.reserve() as usize;
		if self.save().is_err() {
			self.keys[key].paid = false;
			return Err(Unable::Unkept);
		}
		Ok(self.keys[key].hash)
	}

	/// Signs the inputs of `transaction` that are under policies:
	/// with each key of the wallet's that a leaf lists and that has
	/// not signed there, while the condition wants more signers. How
	/// many signatures it made is given: none, if no key of the
	/// wallet's was wanted.
	///
	/// A key that signs the transaction signs with a one-time key
	/// that has not signed: one that signs a channel's state, with
	/// the one-time key of the state's number. The one-time keys are
	/// kept as used before anything is signed with them.
	pub fn sign(&mut self, transaction: &mut Transaction) -> Result<usize, Unable> {
		let (id, cover) = (transaction.id(), transaction.cover());
		let was = self.keys.clone();
		// What is to be signed: for which input, which of its
		// conditions and which of that one's keys; by which key and
		// one-time key of the wallet's; and what.
		let mut signing = Vec::new();
		for (input, spend) in transaction.policies.iter().enumerate() {
			let conditions = spend.conditions.iter().zip(&spend.shown).enumerate();
			for (place, (condition, shown)) in conditions {
				let Shown::Signers(signers) = shown else {
					continue;
				};
				let (by, keys, message, with) = match condition {
					Condition::Signed { by, keys } => (*by, keys, id, None),
					Condition::Rebind { by, keys, channel } => {
						let message = policy::rebind(channel, &cover, spend.state);
						(*by, keys, message, Some(spend.state))
					}
					_ => continue,
				};
				let mut signed = signers.iter().flatten().count();
				for (slot, hash) in keys.iter().enumerate() {
					let open = signers.get(slot).is_some_and(Option::is_none);
					let key = self.by_hash.get(hash).copied().filter(|_| open);
					let Some(key) = key.filter(|_| signed < by as usize) else {
						continue;
					};
					let used = self.keys[key as usize].used;
					let leaf = match with {
						None => self.leaf(key),
						Some(state) => Some(state)
							.filter(|state| *state < 1 << PLAIN && used >> state & 1 == 0),
					};
					let Some(leaf) = leaf else {
						self.keys = was;
						return Err(Unable::Worn);
					};
					self.keys[key as usize].used |= 1 << leaf;
					signing.push((input, place, slot, key, leaf, message));
					signed += 1;
				}
			}
		}
		if signing.is_empty() {
			return Ok(0);
		}
		if self.save().is_err() {
			self.keys = was;
			return Err(Unable::Unkept);
		}
		for (input, place, slot, key, leaf, message) in &signing {
			let signature = self.secret(*key).sign(*leaf, message);
			let public = self.keys[*key as usize].public;
			if let Shown::Signers(signers) = &mut transaction.policies[*input].shown[*place] {
				signers[*slot] = Some((public, signature));
			}
		}
		Ok(signing.len())
	}

	/// The salt of the wallet's commitment to a name: of the seed, the
	/// name, and the number of the key that is to own it.
	fn salt(&self, named: &Named) -> Digest {
		let key = named.key.to_le_bytes();
		blake3::hash(&[SALT_LABEL, &self.seed[..], named.name.bytes(), &key[..]].concat())
	}

	/// The record that the wallet's commitment to a name is of.
	fn record(&self, named: &Named) -> Record {
		Record {
			name: named.name,
			owner: self.keys[named.key as usize].hash,
			value: named.value,
			memo: [0; 32],
		}
	}

	/// The wallet's commitment to a name.
	fn commitment(&self, named: &Named) -> Digest {
		self.record(named).commit(&self.salt(named))
	}

	/// Whether the wallet's commitment to a name is in a block, and
	/// the next block may reveal it still.
	fn live(&self, named: &Named) -> bool {
		named.until().is_some_and(|until| self.height < until)
	}

	/// The names that the wallet has to do with.
	pub fn names(&self) -> impl Iterator<Item = &Named> + '_ {
		self.names.values()
	}

	/// The wallet has to do with `name` no longer: as when its
	/// commitment to it was not taken.
	pub fn forget(&mut self, name: &Name) {
		self.names.remove(name);
	}

	/// Which of the wallet's keys has the hash `hash`, if one has.
	pub fn key_of(&self, hash: &Digest) -> Option<u32> {
		self.by_hash.get(hash).copied()
	}

	/// A transaction that commits to `name`, and leaves `fee`
	/// ([`Wallet::spend`]). The name is to be owned by a key of the
	/// wallet's that is held for it, and to stand for `value`: with
	/// none said, for the hash of another such key, so that what is
	/// paid to the name is the wallet's.
	///
	/// Not while a commitment of the wallet's to that name is in a
	/// block and may be revealed. One that is in no block is let go
	/// for this one.
	pub fn commit(
		&mut self,
		name: Name,
		value: Option<Digest>,
		fee: Fee,
	) -> Result<Transaction, Unable> {
		if self.names.get(&name).is_some_and(|named| self.live(named)) {
			return Err(Unable::Committed);
		}
		let before = self.names.get(&name).copied();
		let mut held = vec![self.reserve()];
		let value = value.unwrap_or_else(|| {
			held.push(self.reserve());
			self.keys[held[1] as usize].hash
		});
		let named = Named {
			name,
			key: held[0],
			value,
			committed: None,
		};
		let operation = Op::Commit {
			commit: self.commitment(&named),
			memo: [0; MEMO],
		};
		self.names.insert(name, named);
		let made = self.spend(
			Vec::new(),
			vec![operation],
			fee,
			Signing::of(Kind::Commit, 0),
		);
		if made.is_err() {
			// As it was: the keys are held for nothing.
			held.iter()
				.for_each(|key| self.keys[*key as usize].paid = false);
			match before {
				Some(before) => self.names.insert(name, before),
				None => self.names.remove(&name),
			};
		}
		made
	}

	/// A transaction that reveals `name`, which the wallet has
	/// committed to in a block, not too long ago: and leaves `fee`.
	pub fn reveal(&mut self, name: &Name, fee: Fee) -> Result<Transaction, Unable> {
		let named = *self.names.get(name).ok_or(Unable::Unnamed)?;
		let (position, _) = named.committed.ok_or(Unable::Uncommitted)?;
		if !self.live(&named) {
			return Err(Unable::Late);
		}
		let operation = Op::Reveal {
			record: self.record(&named),
			salt: self.salt(&named),
			position,
		};
		self.spend(
			Vec::new(),
			vec![operation],
			fee,
			Signing::of(Kind::Reveal, 0),
		)
	}

	/// A transaction that gives the name whose record is `now`, as
	/// the chain has it, another: and leaves `fee`. The owner that
	/// the name has is a key of the wallet's, which signs what the
	/// record is to become, with a one-time key that has not signed.
	///
	/// The name is put under `owner`, and stands for `value`. With no
	/// owner said, under a key of the wallet's that is held for it:
	/// with one, the name is given to whoever has that key. With no
	/// value said, it stands for the owner that is said: or for the
	/// hash of another key of the wallet's, held for that.
	pub fn update(
		&mut self,
		now: &Record,
		owner: Option<Digest>,
		value: Option<Digest>,
		fee: Fee,
	) -> Result<Transaction, Unable> {
		let key = *self.by_hash.get(&now.owner).ok_or(Unable::Unowned)?;
		let kind = match owner {
			Some(_) => Kind::Give,
			None => Kind::Update,
		};
		let leaf = self.leaf(key).ok_or(Unable::Worn)?;
		let before = self.names.get(&now.name).copied();
		let mut held = Vec::new();
		let mut fresh = |wallet: &mut Self| {
			held.push(wallet.reserve());
			wallet.keys[held[held.len() - 1] as usize].hash
		};
		let record = Record {
			name: now.name,
			owner: owner.unwrap_or_else(|| fresh(self)),
			value: value.or(owner).unwrap_or_else(|| fresh(self)),
			memo: now.memo,
		};
		// The one-time key is kept as used by the writing of the file
		// that keeps what the transaction spends as sent: and signs
		// with it ([`Wallet::sign`]). The transaction's id is of the
		// record, and not of the signature, which is put in when it is
		// made.
		self.keys[key as usize].used |= 1 << leaf;
		let public = self.keys[key as usize].public;
		let unsigned = Op::Update {
			record,
			key: public,
			signature: Signature {
				leaf,
				randomizer: [0; 32],
				chains: Vec::new(),
				beside: Vec::new(),
			},
		};
		let named = Named {
			name: now.name,
			key,
			value: now.value,
			committed: None,
		};
		self.names.entry(now.name).or_insert(named);
		let made = self.spend(Vec::new(), vec![unsigned], fee, Signing::of(kind, 0));
		if made.is_err() {
			self.keys[key as usize].used &= !(1 << leaf);
			held.iter()
				.for_each(|key| self.keys[*key as usize].paid = false);
			if before.is_none() {
				self.names.remove(&now.name);
			}
		}
		made
	}

	/// A transaction that sweeps the commitment at `position`, which
	/// is past its time: and leaves `fee`. Whose commitment it is,
	/// is nothing to it.
	pub fn sweep(&mut self, position: u64, fee: Fee) -> Result<Transaction, Unable> {
		let signing = Signing::of(Kind::Sweep, 0);
		self.spend(Vec::new(), vec![Op::Sweep { position }], fee, signing)
	}

	/// What the transaction of the id `id` spends of the wallet's is
	/// the wallet's to spend again: as when the pool did not take it.
	/// The one-time keys that signed it are used all the same.
	pub fn release(&mut self, id: &Digest) {
		for owned in self.outputs.values_mut() {
			if owned.state == State::Sent(*id) {
				owned.state = State::Unspent;
			}
		}
		if let Some(sending) = self.sending.remove(id) {
			self.staged(sending.row, Stage::Cancelled);
		}
	}

	/// The wallet as its store has it ([`TABLES`]): each thing a record,
	/// as the store keeps it, so that what is written when the wallet
	/// changes is what changed. Numbers in values are the lowest byte
	/// first.
	fn records(&self) -> Records {
		let mut records = Records::new();
		let mut put = |table: &'static str, key: &[u8], value: Vec<u8>| {
			records.insert((table, key.to_vec()), value);
		};
		put(ONE, b"secret", self.secret.clone());
		put(ONE, b"height", self.height.to_le_bytes().to_vec());
		put(ONE, b"restored", self.restored_below.to_le_bytes().to_vec());
		for (number, key) in self.keys.iter().enumerate() {
			let mut value = [&key.public.root[..], &key.public.seed[..]].concat();
			value.push(key.public.height as u8);
			value.extend(key.used.to_le_bytes());
			value.push(u8::from(key.paid));
			put(KEYS, &(number as u32).to_be_bytes(), value);
		}
		let first = (self.height + 1).saturating_sub(self.trail.len() as u32);
		for (at, id) in self.trail.iter().enumerate() {
			put(TRAIL_OF, &(first + at as u32).to_be_bytes(), id.to_vec());
		}
		for (position, owned) in &self.outputs {
			let mut value = owned.amount.to_le_bytes().to_vec();
			value.extend(owned.memo);
			value.extend(owned.made.to_le_bytes());
			value.extend(owned.key.to_le_bytes());
			match owned.state {
				State::Unspent => value.push(0),
				State::Sent(id) => {
					value.push(1);
					value.extend(id);
				}
				State::Spent(height) => {
					value.push(2);
					value.extend(height.to_le_bytes());
				}
			}
			put(OUTPUTS, &position.to_be_bytes(), value);
		}
		for (id, (amount, fee)) in &self.begun {
			put(
				BEGUN,
				id,
				[amount.to_le_bytes(), fee.to_le_bytes()].concat(),
			);
		}
		for named in self.names.values() {
			let (position, made) = named.committed.unwrap_or_default();
			let mut value = named.key.to_le_bytes().to_vec();
			value.extend(named.value);
			value.push(u8::from(named.committed.is_some()));
			value.extend(position.to_le_bytes());
			value.extend(made.to_le_bytes());
			put(NAMES, named.name.bytes(), value);
		}
		for (key, (amount, at)) in &self.answered {
			let value = [&amount.to_le_bytes()[..], &at.to_le_bytes()[..]].concat();
			put(ANSWERED, &key.to_be_bytes(), value);
		}
		for (id, sending) in &self.sending {
			let mut value = sending.paid.to_le_bytes().to_vec();
			value.extend(sending.back.to_le_bytes());
			value.extend(sending.fee.to_le_bytes());
			value.extend(sending.row.to_le_bytes());
			if let Some(transaction) = &sending.transaction {
				value.extend(crate::body::encode(std::slice::from_ref(transaction)));
			}
			put(SENDING, id, value);
		}
		for row in &self.rows {
			let mut value = Vec::new();
			row_bytes(&mut value, row);
			put(ROWS, &row.number.to_be_bytes(), value);
		}
		records
	}

	/// The wallet that `records` are ([`Wallet::records`]): none, if they
	/// are not one, each as it was written. Its seed is had now if its
	/// secret is not locked, and when it is opened if it is
	/// ([`Wallet::unlock`]).
	fn from_records(records: &Records) -> Option<Self> {
		let of = |table: &'static str| {
			records
				.range((table, Vec::new())..)
				.take_while(move |((name, _), _)| *name == table)
				.map(|((_, key), value)| (&key[..], &value[..]))
		};
		let one = |key: &[u8]| records.get(&(ONE, key.to_vec()));
		let number = |bytes: &[u8]| Some(u32::from_le_bytes(bytes.try_into().ok()?));
		let secret = one(b"secret")?.clone();
		let seed = match locked(&secret) {
			true => [0; 32],
			false => open_secret(&secret, "").ok()?.seed(),
		};
		let mut wallet = Self::new_kept(seed, secret);
		wallet.height = number(one(b"height")?)?;
		wallet.restored_below = number(one(b"restored")?)?;
		for (at, (key, value)) in of(KEYS).enumerate() {
			let mut left = value;
			let (root, seed) = (take(&mut left)?, take(&mut left)?);
			let [height] = take(&mut left)?;
			let public = Public {
				root,
				seed,
				height: usize::from(height),
			};
			let used = u16::from_le_bytes(take(&mut left)?);
			let [paid] = take(&mut left)?;
			if key != (at as u32).to_be_bytes() || !left.is_empty() {
				return None;
			}
			let hash = public.hash();
			wallet.by_hash.insert(hash, at as u32);
			let paid = paid != 0;
			wallet.keys.push(Key {
				public,
				hash,
				used,
				paid,
			});
		}
		let keys = wallet.keys.len() as u32;
		let mut next = None;
		for (key, value) in of(TRAIL_OF) {
			let height = u32::from_be_bytes(key.try_into().ok()?);
			if next.is_some_and(|next| next != height) {
				return None;
			}
			next = height.checked_add(1);
			wallet.trail.push_back(value.try_into().ok()?);
		}
		if next.is_some_and(|next| next != wallet.height + 1) {
			return None;
		}
		for (key, value) in of(OUTPUTS) {
			let position = u64::from_be_bytes(key.try_into().ok()?);
			let mut left = value;
			let amount = u64::from_le_bytes(take(&mut left)?);
			let memo = take(&mut left)?;
			let made = u32::from_le_bytes(take(&mut left)?);
			let key = u32::from_le_bytes(take(&mut left)?);
			let state = match take(&mut left)? {
				[0] => State::Unspent,
				[1] => State::Sent(take(&mut left)?),
				[2] => State::Spent(u32::from_le_bytes(take(&mut left)?)),
				_ => return None,
			};
			if key >= keys || !left.is_empty() {
				return None;
			}
			let owned = Owned {
				amount,
				memo,
				made,
				key,
				state,
			};
			wallet.outputs.insert(position, owned);
		}
		for (key, value) in of(BEGUN) {
			let mut left = value;
			let amount = u64::from_le_bytes(take(&mut left)?);
			let fee = u64::from_le_bytes(take(&mut left)?);
			if !left.is_empty() {
				return None;
			}
			wallet.begun.insert(key.try_into().ok()?, (amount, fee));
		}
		for (key, value) in of(NAMES) {
			let name = Name::from_bytes(key.try_into().ok()?)?;
			let mut left = value;
			let key = u32::from_le_bytes(take(&mut left)?);
			let value = take(&mut left)?;
			let [committed] = take(&mut left)?;
			let position = u64::from_le_bytes(take(&mut left)?);
			let made = u32::from_le_bytes(take(&mut left)?);
			let committed = match committed {
				0 => None,
				1 => Some((position, made)),
				_ => return None,
			};
			if key >= keys || !left.is_empty() {
				return None;
			}
			let named = Named {
				name,
				key,
				value,
				committed,
			};
			wallet.names.insert(name, named);
		}
		for (key, value) in of(ANSWERED) {
			let key = u32::from_be_bytes(key.try_into().ok()?);
			let mut left = value;
			let amount = u64::from_le_bytes(take(&mut left)?);
			let at = u32::from_le_bytes(take(&mut left)?);
			if key >= keys || !left.is_empty() {
				return None;
			}
			wallet.answered.insert(key, (amount, at));
		}
		for (key, value) in of(SENDING) {
			let mut left = value;
			let paid = u64::from_le_bytes(take(&mut left)?);
			let back = u64::from_le_bytes(take(&mut left)?);
			let fee = u64::from_le_bytes(take(&mut left)?);
			let row = u32::from_le_bytes(take(&mut left)?);
			let transaction = match left.is_empty() {
				true => None,
				false => Some(crate::body::decode(left)?.into_iter().next()?),
			};
			let sending = Sending {
				transaction,
				paid,
				back,
				fee,
				row,
			};
			wallet.sending.insert(key.try_into().ok()?, sending);
		}
		for (at, (key, value)) in of(ROWS).enumerate() {
			let mut left = value;
			let row = read_row(&mut left)?;
			let number = at as u32 + 1;
			if key != number.to_be_bytes() || row.number != number || !left.is_empty() {
				return None;
			}
			wallet.rows.push(row);
		}
		(!wallet.keys.is_empty()).then_some(wallet)
	}

	/// A wallet of `seed` and `secret` with nothing else: to be read
	/// into.
	fn new_kept(seed: [u8; 32], secret: Vec<u8>) -> Self {
		Self {
			seed,
			secret,
			restored_below: 0,
			keys: Vec::new(),
			by_hash: HashMap::new(),
			outputs: BTreeMap::new(),
			trail: VecDeque::new(),
			height: 0,
			begun: BTreeMap::new(),
			names: BTreeMap::new(),
			answered: BTreeMap::new(),
			sending: BTreeMap::new(),
			rows: Vec::new(),
			replaced: None,
			settled: Vec::new(),
			kept: None,
		}
	}

	/// The wallet that the store `path` is: kept in it from here on.
	fn read(path: &Path) -> Result<Self, Error> {
		let store = Store::open(path)?;
		let mut records = Records::new();
		for table in TABLES {
			let read = &mut |key: &[u8], value: &[u8]| {
				records.insert((table, key.to_vec()), value.to_vec());
				true
			};
			store.table(table)?.scan(&[], read)?;
		}
		let mut wallet = Self::from_records(&records).ok_or(Code::WalletCorrupt)?;
		wallet.kept = Some(Kept { store, records });
		Ok(wallet)
	}

	/// Keeps the wallet in a store made for it at `path`, where there is
	/// nothing: a file for its owner alone to read ([`platform::private`]),
	/// made under another name beside it and given its own once all of
	/// the wallet is in it, so that there is never half of a wallet at
	/// `path`.
	fn keep_in(&mut self, path: &Path) -> Result<(), Error> {
		if path.exists() {
			return Err(Code::WalletExists.into());
		}
		let beside = path.with_extension("new");
		let _ = fs::remove_file(&beside);
		let made = (|| {
			drop(platform::private(&beside)?);
			let store = Store::open(&beside)?;
			self.kept = Some(Kept {
				store,
				records: Records::new(),
			});
			self.save()?;
			fs::rename(&beside, path)?;
			if let Some(dir) = path.parent() {
				platform::sync_dir(dir)?;
			}
			Ok(())
		})();
		if made.is_err() {
			self.kept = None;
			let _ = fs::remove_file(&beside);
		}
		made
	}

	/// Whether what the wallet's store has is all of the wallet as it is:
	/// as it is once it is kept ([`Wallet::save`]).
	#[cfg(test)]
	pub(crate) fn kept(&self) -> bool {
		self.kept
			.as_ref()
			.is_some_and(|kept| kept.records == self.records())
	}

	/// Keeps the wallet as it is, in its store: what is other than what
	/// was last kept, in one transaction, which is on the disk before
	/// this returns. A wallet that is kept nowhere has nothing to do.
	pub fn save(&mut self) -> Result<(), Error> {
		if self.kept.is_none() {
			return Ok(());
		}
		let records = self.records();
		let kept = self.kept.as_mut().expect("a wallet that is kept");
		let changed: Vec<_> = records
			.iter()
			.filter(|(key, value)| kept.records.get(*key) != Some(*value))
			.collect();
		let gone: Vec<_> = kept
			.records
			.keys()
			.filter(|key| !records.contains_key(*key))
			.collect();
		if changed.is_empty() && gone.is_empty() {
			return Ok(());
		}
		let mut txn = kept.store.begin();
		for ((table, key), value) in changed {
			txn.put(table, key, value)?;
		}
		for (table, key) in gone {
			txn.delete(table, key)?;
		}
		txn.commit()?;
		kept.records = records;
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use crate::chain::{COIN, Chain, Network, subsidy};
	use crate::error::Code;
	use crate::hash::Digest;
	use crate::name::{Name, Op, REVEAL_UNTIL};
	use crate::payment::{Output, Transaction, commitment};
	use crate::phrase;
	use crate::pool::{DUST, REPLACEMENT_FEE_PER_UNIT};
	use crate::signature::PLAIN;
	use crate::slate::Slate;
	use crate::target::{Schedule, Target};
	use crate::testing::scratch;
	use crate::wallet::{
		ANSWERED_FOR, Ask, Balance, Fee, GAP, Kind, ONE, ROWS, Settled, Stage, State, Unable,
		Wallet, free,
	};
	use crate::work::Params;
	use std::fs;

	const BEGAN: u64 = 1_000_000;

	fn network() -> Network {
		let first = Target::of_zeros(3);
		Network {
			began: BEGAN,
			named: [7; 32],
			nonce: [0; 32],
			schedule: Schedule {
				spacing: 600,
				half_life: 600,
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

	/// `chain` takes a block of `body`, with a transaction after it
	/// that pays `to` what the block is given and what the others
	/// leave. `tag` is in that output's bytes, so that two blocks of
	/// one height are two blocks.
	fn grow(chain: &mut Chain, to: &Digest, tag: u8, mut body: Vec<Transaction>) {
		let height = chain.height() + 1;
		let fees: u64 = body.iter().map(Transaction::fee).sum();
		body.push(Transaction {
			outputs: vec![Output {
				key: *to,
				amount: subsidy(height) + fees,
				memo: [tag; 20],
			}],
			..Transaction::default()
		});
		let time = BEGAN + 600 * u64::from(height);
		let mut block = chain.build(body, time, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain.take_header(&block.header, time).unwrap();
		chain.take_body(&id, block.body).unwrap();
		chain.changes();
	}

	#[test]
	fn wallet_keys() {
		// Every key is made from the seed and its number: the same
		// seed makes the same keys, and another makes others. The
		// current key is the first that nothing was paid to.
		let mut wallet = Wallet::new([1; 32]);
		assert_eq!(wallet.keys(), 1);
		let first = wallet.address();
		assert_eq!((wallet.address(), wallet.keys()), (first, 1));
		assert_eq!(wallet.secret(0).public().hash(), first);
		assert_ne!(wallet.secret(1).public().hash(), first);
		assert_eq!(Wallet::new([1; 32]).address(), first);
		assert_ne!(Wallet::new([2; 32]).address(), first);
		assert_eq!(wallet.secret(0).public().height, PLAIN);
		assert_eq!(wallet.balance(), Balance::default());
		assert_eq!(wallet.at(), None);
		// The lowest one-time key that has not signed.
		assert_eq!(free(0), Some(0));
		assert_eq!(free(0b1011), Some(2));
		assert_eq!(free(u16::MAX >> 1), Some(15));
		assert_eq!(free(u16::MAX), None);
	}

	#[test]
	fn wallet_follows() {
		// The wallet goes through the chain's blocks: what is paid to
		// its keys is its own, at the position that the block gave
		// it, and each key is paid to once where the wallet chooses.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([1; 32]);
		let other = [9; 32];
		grow(&mut chain, &other, 0, Vec::new());
		// A wallet that has gone through nothing begins at the last
		// block: it is new, and what is before is not its own.
		assert!(wallet.follow(&chain));
		assert_eq!(wallet.at(), Some((1, chain.best())));
		assert!(!wallet.follow(&chain));
		assert_eq!(wallet.balance(), Balance::default());
		// Three blocks that pay it: each its current key, which is
		// another each time.
		let mut addresses = Vec::new();
		for _ in 0..3 {
			let to = wallet.address();
			grow(&mut chain, &to, 0, Vec::new());
			assert!(wallet.follow(&chain));
			assert!(!addresses.contains(&to));
			addresses.push(to);
		}
		assert_eq!((wallet.keys(), wallet.at()), (4, Some((4, chain.best()))));
		let owned: Vec<_> = wallet.outputs().collect();
		assert_eq!(owned.len(), 3);
		for (at, (position, owned)) in owned.iter().enumerate() {
			let height = at as u32 + 2;
			assert_eq!(*position, at as u64 + 1);
			assert_eq!((owned.amount, owned.made), (subsidy(height), height));
			assert_eq!((owned.key, owned.state), (at as u32, State::Unspent));
			let record = chain.outputs().record(*position).unwrap();
			assert_eq!(record.commitment, commitment(&addresses[at], owned.amount));
		}
		let all = subsidy(2) + subsidy(3) + subsidy(4);
		let balance = Balance {
			spendable: all,
			outputs: 3,
			..Balance::default()
		};
		assert_eq!(wallet.balance(), balance);
		// Blocks that pay another are gone through, and nothing is
		// the wallet's.
		grow(&mut chain, &other, 0, Vec::new());
		wallet.follow(&chain);
		assert_eq!((wallet.balance(), wallet.at().unwrap().0), (balance, 5));
		// Many blocks at once.
		for _ in 0..5 {
			let to = wallet.address();
			grow(&mut chain, &to, 0, Vec::new());
		}
		assert!(wallet.follow(&chain));
		assert_eq!(wallet.at(), Some((10, chain.best())));
		// The five paid the one key, which was current all the while:
		// and then another is.
		assert_eq!((wallet.balance().outputs, wallet.keys()), (8, 5));
		assert!(wallet.outputs().filter(|(_, owned)| owned.key == 3).count() == 5);
	}

	#[test]
	fn wallet_pays() {
		// A payment: it spends what it must of what the wallet has,
		// all that a key holds together, and pays the rest back.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([1; 32]);
		wallet.follow(&chain);
		for _ in 0..3 {
			let to = wallet.address();
			grow(&mut chain, &to, 0, Vec::new());
			wallet.follow(&chain);
		}
		let given = subsidy(1);
		let to = [9; 32];
		// What it cannot: nothing, more than there can be, and more
		// than it has.
		assert_eq!(
			wallet.pay(&to, 0, Fee::Total(5)).err(),
			Some(Unable::Amount)
		);
		assert_eq!(
			wallet.pay(&to, u64::MAX, Fee::Total(1)).err(),
			Some(Unable::Amount)
		);
		let short = wallet.pay(&to, 3 * given, Fee::Total(1)).err();
		assert_eq!(short, Some(Unable::Short(3 * given)));
		// One output is enough for this: the rest of it is paid to
		// the current key, which nothing was paid to before.
		let current = wallet.address();
		let payment = wallet.pay(&to, given / 2, Fee::Total(7)).unwrap();
		assert!(payment.signed());
		assert_eq!((payment.inputs.len(), payment.fee()), (1, 7));
		assert_eq!(payment.outputs[0].key, to);
		assert_eq!(payment.outputs[0].amount, given / 2);
		assert_eq!(payment.outputs[1].key, current);
		assert_eq!(payment.outputs[1].amount, given - given / 2 - 7);
		assert_eq!(payment.inputs[0].signature.leaf, 0);
		// What it spends is sent, and is not spent again: the rest
		// can be.
		let id = payment.id();
		let sent = payment.inputs[0].position;
		let state = |wallet: &Wallet, position: u64| {
			wallet
				.outputs()
				.find(|(at, _)| *at == position)
				.unwrap()
				.1
				.state
		};
		assert_eq!(state(&wallet, sent), State::Sent(id));
		let balance = wallet.balance();
		assert_eq!((balance.spendable, balance.locked), (2 * given, given));
		let second = wallet.pay(&to, 2 * given - 1, Fee::Total(1)).unwrap();
		assert_eq!(second.inputs.len(), 2);
		assert!(second.signed() && second.outputs.len() == 1);
		assert!(second.inputs.iter().all(|input| input.position != sent));
		assert_eq!(
			wallet.pay(&to, 1, Fee::Total(0)).err(),
			Some(Unable::Short(0))
		);
		// One that the pool did not take is the wallet's again: and a
		// key signs with another one-time key the next time.
		wallet.release(&second.id());
		assert_eq!(wallet.balance().spendable, 2 * given);
		let third = wallet.pay(&to, 2 * given, Fee::Total(0)).unwrap();
		assert!(third.signed());
		assert!(third.inputs.iter().all(|input| input.signature.leaf == 1));
		wallet.release(&third.id());

		// The block that has the first: what it spent is spent, and
		// what it paid back is the wallet's.
		assert!(!wallet.follow(&chain));
		grow(&mut chain, &to, 0, vec![payment.clone()]);
		assert!(wallet.follow(&chain));
		assert_eq!(state(&wallet, sent), State::Spent(4));
		let change = wallet.outputs().find(|(_, owned)| owned.made == 4).unwrap();
		assert_eq!(change.1.amount, given - given / 2 - 7);
		assert_eq!(wallet.balance().spendable, 3 * given - given / 2 - 7);
		assert_ne!(wallet.address(), current);
		// What was sent stays sent, whether a pool holds it or not,
		// until a block has it: so a wallet that comes to where the
		// chain is between signing a payment and the pool's taking it
		// (as a node's does, on another thread) still has it as sent,
		// and is told when a block has it.
		let fourth = wallet.pay(&to, 5, Fee::Total(0)).unwrap();
		let waits = fourth.inputs[0].position;
		wallet.take_settled();
		assert_eq!(state(&wallet, waits), State::Sent(fourth.id()));
		assert!(!wallet.follow(&chain));
		assert_eq!(state(&wallet, waits), State::Sent(fourth.id()));
		assert_eq!(wallet.unconfirmed(), std::slice::from_ref(&fourth));
		grow(&mut chain, &to, 0, vec![fourth.clone()]);
		assert!(wallet.follow(&chain));
		assert_eq!(state(&wallet, waits), State::Spent(5));
		assert_eq!(wallet.take_settled(), [Settled::Sent(fourth.id(), 5, 5)]);
		assert!(wallet.unconfirmed().is_empty());
	}

	#[test]
	fn wallet_fees() {
		// A fee so much a unit of weight: an input weighs one, an output
		// three. Change of less than the least output is left too.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([2; 32]);
		wallet.follow(&chain);
		for _ in 0..2 {
			let to = wallet.address();
			grow(&mut chain, &to, 0, Vec::new());
			wallet.follow(&chain);
		}
		let given = subsidy(1);
		let rate = 30_000;
		let payment = wallet.pay(&[9; 32], given / 2, Fee::PerUnit(rate)).unwrap();
		// One input, the output paid and the change.
		assert_eq!(payment.fee(), rate * 7);
		assert_eq!(payment.outputs[1].amount, given - given / 2 - rate * 7);
		let rows = wallet.rows();
		assert_eq!(rows.len(), 1);
		assert_eq!(
			(rows[0].kind, rows[0].stage, rows[0].fee),
			(Kind::Sent, Stage::Sent, rate * 7)
		);
		// All of the other output, but less than the least output: no
		// change, and what is over is left.
		let near = given - rate * 4 - DUST + 1;
		let all = wallet.pay(&[9; 32], near, Fee::PerUnit(rate)).unwrap();
		assert_eq!(all.outputs.len(), 1);
		assert_eq!(all.fee(), given - near);
		// A slate's fee is had in all when it is begun.
		let mut more = Wallet::new([3; 32]);
		more.follow(&chain);
		let to = more.address();
		grow(&mut chain, &to, 0, Vec::new());
		more.follow(&chain);
		let slate = more.begin(5 * COIN, Fee::PerUnit(rate)).unwrap();
		assert_eq!(slate.fee, rate * 7);
		assert_eq!(more.rows()[0].stage, Stage::Begun);
	}

	#[test]
	fn wallet_replaces() {
		// A payment in no block yet: sped up, from its change; taken back,
		// all of it to the wallet; and given up, if the node does not take
		// what was to take its place. Each a row, with a number that stays.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([4; 32]);
		wallet.follow(&chain);
		for _ in 0..2 {
			let to = wallet.address();
			grow(&mut chain, &to, 0, Vec::new());
			wallet.follow(&chain);
		}
		let given = subsidy(1);
		let rate = 30_000;
		let first = wallet.pay(&[9; 32], COIN, Fee::PerUnit(rate)).unwrap();
		assert_eq!(
			wallet.row_said("1").map(|row| row.transaction),
			Some(Some(first.id()))
		);
		let hex: String = first.id()[..3]
			.iter()
			.map(|byte| format!("{:02x}", byte))
			.collect();
		assert_eq!(wallet.row_said(&hex).map(|row| row.number), Some(1));
		assert_eq!(wallet.row_said("9"), None);
		// Too little to take its place: its fee and the increment for
		// its weight, at the least.
		let least = rate * 7 + REPLACEMENT_FEE_PER_UNIT * 7;
		let low = wallet.bump(1, Some(Fee::Total(least - 1))).err();
		assert_eq!(low, Some(Unable::Fee { min: least }));
		let bumped = wallet.bump(1, None).unwrap();
		assert_eq!(bumped.fee(), least);
		assert_eq!(bumped.outputs[0], first.outputs[0]);
		assert_eq!(
			bumped.outputs[1].amount,
			first.outputs[1].amount - (least - rate * 7)
		);
		assert_eq!(
			(bumped.inputs[0].position, bumped.inputs[0].signature.leaf),
			(first.inputs[0].position, 1)
		);
		assert!(bumped.signed());
		let rows = wallet.rows();
		assert_eq!(
			(rows[0].stage, rows[1].kind, rows[1].of),
			(Stage::Replaced(2), Kind::Bump, Some(1))
		);
		assert_eq!(wallet.unconfirmed(), std::slice::from_ref(&bumped));
		// What is replaced is so no longer.
		assert_eq!(wallet.bump(1, None).err(), Some(Unable::Unpending));
		// Taken back: what it spent, all back to the wallet.
		let back = wallet.cancel(2, None).unwrap().unwrap();
		assert_eq!(back.outputs.len(), 1);
		assert!(wallet.key_of(&back.outputs[0].key).is_some());
		assert_eq!(back.fee(), least + REPLACEMENT_FEE_PER_UNIT * 4);
		assert_eq!(back.outputs[0].amount, given - back.fee());
		assert_eq!(wallet.rows()[1].stage, Stage::Replaced(3));
		assert_eq!(wallet.balance().pending, given - back.fee());
		// One that the node would not take: the other is as it was.
		let again = wallet.bump(3, None).unwrap();
		wallet.unreplace(&again.id());
		assert_eq!(
			(wallet.rows()[2].stage, wallet.rows()[3].stage),
			(Stage::Sent, Stage::Cancelled)
		);
		assert_eq!(wallet.unconfirmed(), std::slice::from_ref(&back));
		assert_eq!(wallet.resend(3), Ok(back.clone()));
		// Once a block has it, it is not to be taken back.
		grow(&mut chain, &[8; 32], 0, vec![back.clone()]);
		wallet.follow(&chain);
		assert_eq!(wallet.rows()[2].stage, Stage::Confirmed(3));
		assert_eq!(wallet.cancel(3, None).err(), Some(Unable::Landed));
		assert_eq!(wallet.balance().pending, 0);
		// A payment begun and not signed is given up; one answered is
		// waited for no longer.
		let slate = wallet.begin(COIN, Fee::Total(1000)).unwrap();
		let number = wallet.rows().len() as u32;
		assert_eq!(wallet.cancel(number, None), Ok(None));
		assert_eq!(
			(wallet.begun(), wallet.rows()[number as usize - 1].stage),
			(0, Stage::Cancelled)
		);
		let mut other = Wallet::new([5; 32]);
		let answer = other.answer(&slate).unwrap();
		assert_eq!(other.rows()[0].kind, Kind::Received);
		assert_eq!(other.balance().unverified, COIN);
		assert_eq!(other.cancel(1, None), Ok(None));
		assert_eq!(
			(other.balance().unverified, other.rows()[0].stage),
			(0, Stage::Cancelled)
		);
		assert!(answer.to.is_some());
	}

	#[test]
	fn wallet_branches() {
		// The chain goes over to another branch: the blocks that are
		// no longer of it are taken back, with what they paid the
		// wallet and what they spent of it, and those of the branch
		// gone through.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([1; 32]);
		wallet.follow(&chain);
		let first = wallet.address();
		grow(&mut chain, &first, 0, Vec::new());
		let mut other = Chain::new(network());
		let block = chain.at(1).unwrap();
		let header = *chain.header(&block).unwrap();
		other.take_header(&header, BEGAN + 600).unwrap();
		other
			.take_body(&block, chain.body(&block).unwrap())
			.unwrap();
		wallet.follow(&chain);
		// On its own branch: a payment, mined, and a block that pays
		// the wallet.
		let payment = wallet.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		let second = wallet.address();
		grow(&mut chain, &second, 0, vec![payment.clone()]);
		wallet.follow(&chain);
		assert_eq!(wallet.balance().outputs, 2);
		let was = wallet.balance().spendable;
		assert_eq!(was, subsidy(1) - 5 + subsidy(2));
		// The other branch is longer, and has nothing of the wallet
		// after the first block.
		for tag in 1..=3 {
			grow(&mut other, &[8; 32], tag, Vec::new());
		}
		for height in 2..=4 {
			let id = other.at(height).unwrap();
			let header = *other.header(&id).unwrap();
			chain.take_header(&header, BEGAN + 600 * 5).unwrap();
			chain.take_body(&id, other.body(&id).unwrap()).unwrap();
		}
		chain.changes();
		assert_eq!(chain.best(), other.best());
		assert!(wallet.follow(&chain));
		assert_eq!(wallet.at(), Some((4, chain.best())));
		// What the first block paid is unspent again: and nothing
		// else is the wallet's.
		let owned: Vec<_> = wallet.outputs().collect();
		assert_eq!(owned.len(), 1);
		assert_eq!((owned[0].0, owned[0].1.state), (0, State::Unspent));
		assert_eq!(wallet.balance().spendable, subsidy(1));
		// The key that the lost block paid was paid to, all the same:
		// it is not the current one again.
		assert!(wallet.address() != first && wallet.address() != second);
	}

	#[test]
	fn wallet_scans() {
		// Where the blocks are not had, the wallet reads every output
		// of the chain: and has what is unspent of its own.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([1; 32]);
		wallet.follow(&chain);
		for _ in 0..3 {
			let to = wallet.address();
			grow(&mut chain, &to, 0, Vec::new());
			wallet.follow(&chain);
		}
		let payment = wallet.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		wallet.follow(&chain);
		let unspent = |wallet: &Wallet| -> Vec<(u64, u64, u32)> {
			let unspent = wallet
				.outputs()
				.filter(|(_, owned)| owned.state == State::Unspent);
			unspent
				.map(|(position, owned)| (position, owned.amount, owned.key))
				.collect()
		};
		let (followed, balance) = (unspent(&wallet), wallet.balance());
		assert_eq!(followed.len(), 3);
		// The same wallet, which has its keys and nothing else: as
		// one whose file has the keys and whose chain has moved on
		// past what it can follow.
		let mut scanned = Wallet::new([1; 32]);
		while scanned.keys() < wallet.keys() {
			scanned.derive();
		}
		assert_eq!(scanned.scan(&chain), 3);
		assert_eq!((unspent(&scanned), scanned.balance()), (followed, balance));
		assert_eq!(scanned.at(), Some((4, chain.best())));
		// (It does not know that a key whose output is spent was ever
		// paid to: that is kept with the keys, and is not to be found
		// on the chain. A wallet that scans has its keys as they were
		// kept, with that.)
		assert_ne!(scanned.address(), wallet.address());
		// A wallet of another seed finds nothing: and one that has
		// not the keys that were paid, nothing of theirs.
		assert_eq!(Wallet::new([2; 32]).scan(&chain), 0);
		assert_eq!(Wallet::new([1; 32]).scan(&chain), 0);
		// Following, from a block that the chain has not: it is
		// taken back, with those before it, as far as the wallet
		// remembers, and then every output is read.
		let mut lost = Wallet::new([1; 32]);
		while lost.keys() < wallet.keys() {
			lost.derive();
		}
		lost.trail.push_back([5; 32]);
		lost.height = 2;
		assert!(lost.follow(&chain));
		assert_eq!((unspent(&lost), lost.at()), (unspent(&wallet), wallet.at()));
	}

	#[test]
	fn wallet_kept() {
		// The wallet is its store: read back, it is as it was, with its
		// keys, what they have signed, where it had come to and what it
		// has. It is one node's at a time, and its owner's alone to read.
		// And what is not a wallet's store is none.
		let dir = scratch("wallet_kept");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("wallet");
		// A new one is made where there is none: of a seed of its
		// own, and kept at once.
		let wallet = Wallet::open(&path).unwrap();
		let other = Wallet::open(&dir.join("other")).unwrap();
		assert_ne!(wallet.seed, other.seed);
		assert!(!path.with_extension("new").exists());
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let mode = fs::metadata(&path).unwrap().permissions().mode();
			assert_eq!(mode & 0o777, 0o600);
		}
		let opened = Wallet::open(&path).err().map(|err| err.code());
		assert_eq!(opened, Some(Code::StoreLocked));
		let seed = wallet.seed;
		drop(wallet);
		let mut wallet = Wallet::open(&path).unwrap();
		assert_eq!(wallet.seed, seed);
		let mut chain = Chain::new(network());
		wallet.follow(&chain);
		for _ in 0..2 {
			let to = wallet.address();
			grow(&mut chain, &to, 0, Vec::new());
			wallet.follow(&chain);
		}
		// A payment keeps the one-time key as used, and what it
		// spends as sent, before it is signed: the store has both.
		let payment = wallet.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		let (keys, at) = (wallet.keys.clone(), wallet.at());
		drop(wallet);
		let mut wallet = Wallet::open(&path).unwrap();
		assert_eq!(wallet.keys, keys);
		assert_eq!(wallet.keys.iter().filter(|key| key.used == 1).count(), 1);
		let sent = wallet
			.outputs()
			.filter(|(_, owned)| owned.state == State::Sent(payment.id()));
		assert_eq!(sent.count(), 1);
		// And where it had come to, with the rest.
		assert_eq!(wallet.at(), at);
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		wallet.follow(&chain);
		wallet.save().unwrap();
		let records = wallet.records();
		let (balance, outputs) = (wallet.balance(), wallet.outputs.clone());
		let (address, held) = (wallet.address(), wallet.keys());
		drop(wallet);
		let mut read = Wallet::open(&path).unwrap();
		assert_eq!(read.records(), records);
		assert_eq!((read.balance(), read.outputs.clone()), (balance, outputs));
		assert_eq!((read.address(), read.keys()), (address, held));
		assert!(!read.follow(&chain));
		// What is not one, each thing as it was written, is none: with no
		// secret, a row out of its place, or a byte more.
		assert!(Wallet::from_records(&records).is_some());
		let mut none = records.clone();
		none.remove(&(ONE, b"secret".to_vec()));
		assert!(Wallet::from_records(&none).is_none());
		let mut more = records.clone();
		more.get_mut(&(ONE, b"height".to_vec())).unwrap().push(0);
		assert!(Wallet::from_records(&more).is_none());
		let mut rows = records.clone();
		let row = rows.remove(&(ROWS, 1u32.to_be_bytes().to_vec())).unwrap();
		rows.insert((ROWS, 2u32.to_be_bytes().to_vec()), row);
		assert!(Wallet::from_records(&rows).is_none());
		// Nor is a file that is no store, which is left as it was; and a
		// wallet is not made where there is one.
		drop(read);
		let junk = dir.join("junk");
		fs::write(&junk, b"not a wallet").unwrap();
		assert!(Wallet::open(&junk).is_err());
		assert_eq!(fs::read(&junk).unwrap(), b"not a wallet");
		let mut again = Wallet::new([5; 32]);
		let there = again.keep_in(&path).err().map(|err| err.code());
		assert_eq!(there, Some(Code::WalletExists));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn wallet_slates() {
		// A payment by slate: begun by the wallet that pays, answered
		// by the one that is paid, and finished by the first, once.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 32]), Wallet::new([2; 32]));
		payer.follow(&chain);
		for _ in 0..2 {
			let to = payer.address();
			grow(&mut chain, &to, 0, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let given = subsidy(1);
		// Begun: of an amount that the wallet has, which is not set
		// aside. Not of nothing, nor of more than it has.
		assert_eq!(payer.begin(0, Fee::Total(1)).err(), Some(Unable::Amount));
		assert_eq!(
			payer.begin(2 * given, Fee::Total(1)).err(),
			Some(Unable::Short(2 * given))
		);
		let slate = payer.begin(700, Fee::Total(5)).unwrap();
		assert_eq!((slate.amount, slate.fee, slate.to), (700, 5, None));
		assert_eq!((payer.begun(), payer.balance().spendable), (1, 2 * given));
		let other = payer.begin(700, Fee::Total(5)).unwrap();
		assert_ne!(other.id, slate.id);
		// Answered: with the current key of the wallet that is paid,
		// which is then another. Each answer is another key.
		let key = paid.address();
		let answer = paid.answer(&slate).unwrap();
		assert_eq!(
			answer,
			Slate {
				to: Some(key),
				..slate
			}
		);
		assert_ne!(paid.address(), key);
		let again = paid.answer(&slate).unwrap();
		assert!(again.to != answer.to && again.to.is_some());
		assert_eq!(paid.answer(&answer).err(), Some(Unable::Answered));
		let nothing = Slate { amount: 0, ..slate };
		assert_eq!(paid.answer(&nothing).err(), Some(Unable::Amount));
		// Finished: not one that is not answered, nor one of another
		// amount or fee than it was begun with, nor one that this
		// wallet did not begin.
		assert_eq!(payer.finish(&slate).err(), Some(Unable::Unanswered));
		let more = Slate {
			amount: 701,
			..answer
		};
		assert_eq!(payer.finish(&more).err(), Some(Unable::Changed));
		let cheaper = Slate { fee: 4, ..answer };
		assert_eq!(payer.finish(&cheaper).err(), Some(Unable::Changed));
		let stranger = Slate {
			id: [9; 16],
			..answer
		};
		assert_eq!(payer.finish(&stranger).err(), Some(Unable::Unknown));
		assert_eq!(paid.finish(&answer).err(), Some(Unable::Unknown));
		assert_eq!(payer.begun(), 2);
		// The payment: to the key that the answer says, signed.
		let payment = payer.finish(&answer).unwrap();
		assert!(payment.signed());
		assert_eq!(
			(payment.outputs[0].key, payment.outputs[0].amount),
			(key, 700)
		);
		assert_eq!((payment.fee(), payer.begun()), (5, 1));
		// And once: the answer does not pay again.
		assert_eq!(payer.finish(&answer).err(), Some(Unable::Unknown));
		// If the node did not take it, it is to be finished yet.
		payer.release(&payment.id());
		payer.reopen(&answer);
		let second = payer.finish(&answer).unwrap();
		assert_eq!(second.outputs[0].key, key);
		// One that there is not enough for, when it is finished,
		// something else having been paid meanwhile: it stays begun.
		let large = payer.begin(given, Fee::Total(0)).unwrap();
		let answered = paid.answer(&large).unwrap();
		let between = payer.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		assert_eq!(payer.finish(&answered).err(), Some(Unable::Short(0)));
		assert_eq!(payer.begun(), 2);
		payer.release(&between.id());
		// The block that has the payment: the wallet that is paid
		// has it, at the key that it answered with.
		grow(&mut chain, &[8; 32], 0, vec![second]);
		paid.follow(&chain);
		let owned: Vec<_> = paid.outputs().collect();
		assert_eq!(
			(owned.len(), owned[0].1.amount, owned[0].1.key),
			(1, 700, 0)
		);
	}

	#[test]
	fn wallet_coming() {
		// What is coming and what is leaving, before a block has it: a
		// slate that the wallet answered is unverified, until a block
		// pays it; what a payment pays back is pending, and what it
		// spends locked, until a block has it. Each is told of when a
		// block settles it, and each is kept in the file.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 32]), Wallet::new([2; 32]));
		payer.follow(&chain);
		paid.follow(&chain);
		let to = payer.address();
		grow(&mut chain, &to, 0, Vec::new());
		payer.follow(&chain);
		paid.follow(&chain);
		let given = subsidy(1);
		let slate = payer.begin(700, Fee::Total(7)).unwrap();
		let answered = paid.answer(&slate).unwrap();
		let unverified = Balance {
			unverified: 700,
			..Balance::default()
		};
		assert_eq!(paid.balance(), unverified);
		let payment = payer.finish(&answered).unwrap();
		let balance = payer.balance();
		let coming = (balance.spendable, balance.pending, balance.locked);
		assert_eq!(coming, (0, given - 707, given));
		// Kept: a wallet read from what it keeps has the same.
		let read = Wallet::from_records(&payer.records()).unwrap();
		assert_eq!(read.balance(), payer.balance());
		let read = Wallet::from_records(&paid.records()).unwrap();
		assert_eq!(read.balance(), paid.balance());
		// The block that has it settles both, and each is told of once.
		grow(&mut chain, &[8; 32], 0, vec![payment.clone()]);
		payer.follow(&chain);
		paid.follow(&chain);
		assert_eq!(paid.take_settled(), [Settled::Received(700, 2)]);
		assert_eq!(payer.take_settled(), [Settled::Sent(payment.id(), 700, 2)]);
		assert!(paid.take_settled().is_empty() && payer.take_settled().is_empty());
		let settled = Balance {
			spendable: 700,
			outputs: 1,
			..Balance::default()
		};
		assert_eq!(paid.balance(), settled);
		let balance = payer.balance();
		let left = (balance.spendable, balance.pending, balance.locked);
		assert_eq!(left, (given - 707, 0, 0));
		// A payment that the pool lets go of is nothing that is
		// coming: what it spent is the wallet's again.
		let slate = payer.begin(5, Fee::Total(0)).unwrap();
		let answered = paid.answer(&slate).unwrap();
		let dropped = payer.finish(&answered).unwrap();
		assert!(payer.balance().pending > 0);
		payer.release(&dropped.id());
		let balance = payer.balance();
		let left = (balance.spendable, balance.pending, balance.locked);
		assert_eq!(left, (given - 707, 0, 0));
		// And a slate that was answered and never paid is told of as
		// coming no longer, long after.
		assert_eq!(paid.balance().unverified, 5);
		paid.height += ANSWERED_FOR - 1;
		paid.forget_settled();
		assert_eq!(paid.balance().unverified, 5);
		paid.height += 1;
		paid.forget_settled();
		assert_eq!(paid.balance().unverified, 0);
	}

	#[test]
	fn wallet_password() {
		// A wallet's secret is the entropy of its phrase, locked under
		// its password: the file has neither as it is, and is opened
		// with the password alone. The phrase is said with it.
		let dir = scratch("wallet_password");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("wallet");
		let mut asked = Vec::new();
		let mut ask = |what: Ask| {
			asked.push(what);
			Ok(String::from("correct horse"))
		};
		let (wallet, made) = Wallet::open_with(&path, &mut ask).unwrap();
		assert_eq!(asked, [Ask::New]);
		let words = made.unwrap();
		let entropy = phrase::entropy(&words).unwrap();
		assert!(wallet.locked());
		assert_eq!(wallet.seed, phrase::seed(&entropy));
		let bytes = fs::read(&path).unwrap();
		for secret in [&entropy[..], &wallet.seed[..]] {
			assert!(!bytes.windows(secret.len()).any(|window| window == secret));
		}
		let (seed, keys) = (wallet.seed, wallet.keys.clone());
		drop(wallet);
		// Opened again: with the password, and not with another or none.
		let wrong = Wallet::open_with(&path, &mut |_| Ok(String::from("wrong")));
		assert_eq!(
			wrong.err().map(|err| err.code()),
			Some(Code::WalletPassword)
		);
		let none = Wallet::open(&path);
		assert_eq!(none.err().map(|err| err.code()), Some(Code::WalletPassword));
		let mut asked = Vec::new();
		let mut ask = |what: Ask| {
			asked.push(what);
			Ok(String::from("correct horse"))
		};
		let (read, made) = Wallet::open_with(&path, &mut ask).unwrap();
		assert_eq!((asked, made), (vec![Ask::Unlock], None));
		assert_eq!((read.seed, read.keys.clone()), (seed, keys));
		// The phrase, with the password.
		let told = read.phrase("wrong").err().map(|err| err.code());
		assert_eq!(told, Some(Code::WalletPassword));
		assert_eq!(read.phrase("correct horse").unwrap(), Some(words.clone()));
		// The password changed, and then taken away: with the one it has.
		let mut read = read;
		let changed = read
			.set_password("wrong", "new")
			.err()
			.map(|err| err.code());
		assert_eq!(changed, Some(Code::WalletPassword));
		read.set_password("correct horse", "new").unwrap();
		drop(read);
		let (mut read, _) = Wallet::open_with(&path, &mut |_| Ok(String::from("new"))).unwrap();
		read.set_password("new", "").unwrap();
		assert!(!read.locked());
		drop(read);
		let open = Wallet::open(&path).unwrap();
		assert_eq!((open.seed, open.phrase("").unwrap()), (seed, Some(words)));
		// A wallet of before there were phrases has none.
		assert_eq!(Wallet::new([3; 32]).phrase("").unwrap(), None);
	}

	#[test]
	fn wallet_restored() {
		// A wallet made again from its phrase finds what was paid to its
		// keys, past gaps of fewer than GAP keys, and has what the wallet
		// that it was had. Its keys of that wallet sign from the highest
		// one-time key down, and it is paid to keys of its own.
		let dir = scratch("wallet_restored");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let entropy = [9; 16];
		let mut first = Wallet::of_phrase(&entropy, "").unwrap();
		while first.keys.len() < 12 {
			first.derive();
		}
		let mut chain = Chain::new(network());
		for key in [0, 3, 7] {
			let to = first.keys[key].hash;
			grow(&mut chain, &to, 0, Vec::new());
		}
		first.scan(&chain);
		let had = first.balance();
		assert_eq!(had.outputs, 3);
		// Made again: where there is a wallet already, not.
		let path = dir.join("wallet");
		fs::write(&path, b"there").unwrap();
		let there = Wallet::restore(&path, &entropy, "")
			.err()
			.map(|err| err.code());
		assert_eq!(there, Some(Code::WalletExists));
		fs::remove_file(&path).unwrap();
		let mut again = Wallet::restore(&path, &entropy, "pass").unwrap();
		assert!(again.locked());
		assert_eq!(again.restored_below, GAP);
		again.follow(&chain);
		assert_eq!(again.balance(), had);
		assert_eq!(again.restored_below, 7 + 1 + GAP);
		// What it is paid to is past all that was found.
		let current = again.current();
		assert_eq!(current, 7 + 1 + GAP);
		assert!(again.keys[..current as usize].iter().all(|key| key.paid));
		// Kept, with how many keys were found again.
		again.save().unwrap();
		let kept = (again.restored_below, again.keys.len());
		drop(again);
		let mut again = Wallet::open_with(&path, &mut |_| Ok(String::from("pass")))
			.unwrap()
			.0;
		assert_eq!((again.restored_below, again.keys.len()), kept);
		// It spends: each key of the wallet that it was signs with its
		// highest one-time key.
		let paid = again.pay(&[7; 32], subsidy(1) + 1, Fee::Total(0)).unwrap();
		assert_eq!(paid.inputs.len(), 2);
		for input in &paid.inputs {
			let key = again.outputs[&input.position].key;
			assert_eq!(again.keys[key as usize].used, 1 << 15);
		}
		assert_eq!(Wallet::leaf_of(0, false), Some(0));
		assert_eq!(Wallet::leaf_of(0, true), Some(15));
		assert_eq!(Wallet::leaf_of(1 << 15, true), Some(14));
		assert_eq!(Wallet::leaf_of(u16::MAX, true), None);
		// A block that pays the last key that it found again has the
		// keys past it found too.
		let past = again.keys[(again.restored_below - 1) as usize].hash;
		grow(&mut chain, &past, 0, vec![paid]);
		again.follow(&chain);
		assert_eq!(again.restored_below, 7 + 1 + GAP + GAP);
	}

	#[test]
	fn wallet_slates_kept() {
		// What is begun is kept with the wallet.
		let dir = scratch("wallet_slates_kept");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("wallet");
		let mut wallet = Wallet::new([4; 32]);
		wallet.keep_in(&path).unwrap();
		let mut chain = Chain::new(network());
		wallet.follow(&chain);
		let to = wallet.address();
		grow(&mut chain, &to, 0, Vec::new());
		wallet.follow(&chain);
		wallet.save().unwrap();
		// A slate that is begun is in the file: a wallet read from
		// it finishes it, and one that answered holds its key as
		// paid to.
		let slate = wallet.begin(700, Fee::Total(5)).unwrap();
		drop(wallet);
		let mut read = Wallet::open(&path).unwrap();
		assert_eq!(read.begun(), 1);
		let mut paid = Wallet::open(&dir.join("paid")).unwrap();
		let key = paid.address();
		let answer = paid.answer(&slate).unwrap();
		drop(paid);
		assert_ne!(Wallet::open(&dir.join("paid")).unwrap().address(), key);
		assert!(read.finish(&answer).is_ok());
		drop(read);
		assert_eq!(Wallet::open(&path).unwrap().begun(), 0);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn wallet_names() {
		// A name, taken by the wallet: committed to, revealed, put
		// under another key, and given to another wallet.
		let mut chain = Chain::new(network());
		let (mut wallet, mut other) = (Wallet::new([1; 32]), Wallet::new([2; 32]));
		wallet.follow(&chain);
		for _ in 0..4 {
			let to = wallet.address();
			grow(&mut chain, &to, 0, Vec::new());
			wallet.follow(&chain);
		}
		other.follow(&chain);
		let alice = Name::new("alice").unwrap();
		// Nothing of a name that it has not committed to.
		assert_eq!(
			wallet.reveal(&alice, Fee::Total(0)).err(),
			Some(Unable::Unnamed)
		);
		assert_eq!(wallet.names().count(), 0);
		// The commitment: a transaction that spends something of the
		// wallet's, pays it back but for what it leaves, and commits.
		// A key is held to own the name, and another to be what it
		// stands for: neither is what the wallet is paid to.
		let keys = wallet.keys() - 1;
		assert_eq!(wallet.address(), wallet.keys[keys].hash);
		let commit = wallet.commit(alice, None, Fee::Total(7)).unwrap();
		assert!(commit.signed());
		assert!(matches!(commit.operations[..], [Op::Commit { .. }]));
		assert_eq!(
			(commit.inputs.len(), commit.outputs.len(), commit.fee()),
			(1, 1, 7)
		);
		let named = *wallet.names().next().unwrap();
		assert_eq!(
			(named.name, named.key as usize, named.committed),
			(alice, keys, None)
		);
		let (owner, value) = (wallet.keys[keys].hash, wallet.keys[keys + 1].hash);
		assert_eq!(named.value, value);
		assert_eq!(commit.outputs[0].key, wallet.keys[keys + 2].hash);
		assert_eq!(wallet.address(), wallet.keys[keys + 2].hash);
		// In no block yet, it is not to be revealed.
		assert_eq!(
			wallet.reveal(&alice, Fee::Total(0)).err(),
			Some(Unable::Uncommitted)
		);
		// The block that has it: the wallet knows where it lies, the
		// output after the transaction's own.
		let next = chain.outputs().next();
		grow(&mut chain, &[8; 32], 0, vec![commit]);
		assert!(wallet.follow(&chain));
		let named = *wallet.names().next().unwrap();
		assert_eq!(named.committed, Some((next + 1, 5)));
		assert_eq!(named.until(), Some(5 + REVEAL_UNTIL));
		assert_eq!(
			wallet.commit(alice, None, Fee::Total(0)).err(),
			Some(Unable::Committed)
		);
		// A block taken back: it lies nowhere, until the block is
		// gone through again.
		let kept = (wallet.outputs.clone(), wallet.trail.clone());
		wallet.back();
		assert_eq!(wallet.names().next().unwrap().committed, None);
		wallet.follow(&chain);
		assert_eq!(
			wallet.names().next().unwrap().committed,
			Some((next + 1, 5))
		);
		assert_eq!((wallet.outputs.clone(), wallet.trail.clone()), kept);
		// Past its time, it is not revealed: and may be committed to
		// again.
		let height = wallet.height;
		wallet.height = 5 + REVEAL_UNTIL;
		assert_eq!(
			wallet.reveal(&alice, Fee::Total(0)).err(),
			Some(Unable::Late)
		);
		wallet.height = height;
		// Revealed: the name is registered as the commitment said.
		let reveal = wallet.reveal(&alice, Fee::Total(0)).unwrap();
		assert!(reveal.signed());
		let Op::Reveal {
			record, position, ..
		} = &reveal.operations[0]
		else {
			panic!("no reveal");
		};
		assert_eq!(
			(record.owner, record.value, *position),
			(owner, value, next + 1)
		);
		grow(&mut chain, &[8; 32], 0, vec![reveal]);
		wallet.follow(&chain);
		let record = chain.names().record(&alice).unwrap();
		assert_eq!((record.owner, record.value), (owner, value));
		// Kept, and read back.
		let read = Wallet::from_records(&wallet.records()).unwrap();
		assert_eq!(
			read.names().collect::<Vec<_>>(),
			wallet.names().collect::<Vec<_>>()
		);
		assert_eq!(read.records(), wallet.records());

		// Put under another key of the wallet's, with another value:
		// the key that owned it signs, with a one-time key that is
		// kept as used.
		let keys = wallet.keys() - 1;
		assert_eq!(wallet.address(), wallet.keys[keys].hash);
		let update = wallet.update(&record, None, None, Fee::Total(3)).unwrap();
		assert!(update.signed());
		let Op::Update {
			record: becomes,
			key,
			..
		} = &update.operations[0]
		else {
			panic!("no update");
		};
		assert_eq!((key.hash(), update.fee()), (owner, 3));
		assert_eq!(becomes.owner, wallet.keys[keys].hash);
		assert_eq!(becomes.value, wallet.keys[keys + 1].hash);
		assert_eq!(wallet.keys[named.key as usize].used, 1);
		assert!(wallet.keys[keys].paid && wallet.keys[keys + 1].paid);
		grow(&mut chain, &[8; 32], 0, vec![update]);
		wallet.follow(&chain);
		let record = chain.names().record(&alice).unwrap();
		assert_eq!(record.owner, wallet.keys[keys].hash);
		// With a value that is said.
		let update = wallet
			.update(&record, None, Some([7; 32]), Fee::Total(0))
			.unwrap();
		grow(&mut chain, &[8; 32], 0, vec![update]);
		wallet.follow(&chain);
		let before = record.owner;
		let record = chain.names().record(&alice).unwrap();
		assert_eq!(record.value, [7; 32]);
		assert!(record.owner != before && wallet.key_of(&record.owner).is_some());

		// Given: to a key of another wallet's, which the name then
		// stands for. That wallet has to do with the name when the
		// block has it, and is not paid to that key again.
		let to = other.address();
		let give = wallet
			.update(&record, Some(to), None, Fee::Total(0))
			.unwrap();
		grow(&mut chain, &[8; 32], 0, vec![give]);
		wallet.follow(&chain);
		assert!(other.follow(&chain));
		let record = chain.names().record(&alice).unwrap();
		assert_eq!((record.owner, record.value), (to, to));
		let named: Vec<_> = other.names().map(|named| (named.name, named.key)).collect();
		assert_eq!(named, [(alice, 0)]);
		assert_ne!(other.address(), to);
		// It is the first wallet's no longer.
		assert_eq!(
			wallet.update(&record, None, None, Fee::Total(0)).err(),
			Some(Unable::Unowned)
		);
		assert_eq!((wallet.key_of(&to), other.key_of(&to)), (None, Some(0)));

		// A wallet that has nothing to spend makes none of these: and
		// nothing is held or used for it.
		let was = other.keys.clone();
		assert_eq!(
			other.update(&record, None, None, Fee::Total(0)).err(),
			Some(Unable::Short(0))
		);
		let bob = Name::new("bob").unwrap();
		assert_eq!(
			other.commit(bob, None, Fee::Total(0)).err(),
			Some(Unable::Short(0))
		);
		assert_eq!(other.sweep(3, Fee::Total(0)).err(), Some(Unable::Short(0)));
		let flags = |keys: &[super::Key]| -> Vec<(u16, bool)> {
			keys.iter().map(|key| (key.used, key.paid)).collect()
		};
		assert_eq!(flags(&other.keys[..was.len()]), flags(&was));
		assert_eq!(other.names().count(), 1);
		// More than it has: the same.
		let all = wallet.balance().spendable;
		assert_eq!(
			wallet.commit(bob, None, Fee::Total(all + 1)).err(),
			Some(Unable::Short(all))
		);
		assert_eq!(wallet.names().count(), 1);

		// A sweep is a transaction of the wallet's as the others are.
		let sweep = wallet.sweep(3, Fee::Total(1)).unwrap();
		assert!(sweep.signed() && sweep.operations == [Op::Sweep { position: 3 }]);
		wallet.release(&sweep.id());

		// Read from the chain alone: the names that keys of the
		// wallet own, and where its commitments lie.
		let commit = wallet.commit(bob, Some([4; 32]), Fee::Total(0)).unwrap();
		let next = chain.outputs().next();
		grow(&mut chain, &to, 0, vec![commit]);
		wallet.follow(&chain);
		other.follow(&chain);
		let mut followed: Vec<_> = wallet.names().copied().collect();
		assert_eq!(followed[1].committed, Some((next + 1, chain.height())));
		wallet.scan(&chain);
		// (A commitment that was revealed is in the tree no longer,
		// and lies nowhere.)
		followed[0].committed = None;
		assert_eq!(wallet.names().copied().collect::<Vec<_>>(), followed);
		let mut scanned = Wallet::new([2; 32]);
		assert_eq!((scanned.scan(&chain), scanned.names().count()), (1, 1));
		assert_eq!(scanned.names().next().unwrap().name, alice);
	}

	#[test]
	fn wallet_signs() {
		// The wallet signs under a policy with the keys of its own
		// that a leaf lists: as many as are wanted, each with a
		// one-time key that is kept as used.
		use crate::policy::{Condition, Policy, Shown, Spend};
		use crate::terms::{unsigned, wanted};
		let mut wallet = Wallet::new([1; 32]);
		let held: Vec<Digest> = (0..3).map(|_| wallet.hold().unwrap()).collect();
		assert!(held[0] != held[1] && !held.contains(&wallet.address()));
		let keys: Vec<u32> = held
			.iter()
			.map(|hash| wallet.key_of(hash).unwrap())
			.collect();
		let spending = |leaf: Vec<Condition>, state: u32| {
			let policy = Policy(vec![leaf.clone()]);
			let mut spend = Spend::of(&policy, 0, 1000, 7).unwrap();
			spend.shown = unsigned(&leaf, None).unwrap();
			spend.state = state;
			Transaction {
				policies: vec![spend],
				outputs: vec![Output {
					key: [4; 32],
					amount: 990,
					memo: [0; 20],
				}],
				covered: 1,
				..Transaction::default()
			}
		};
		let used = |wallet: &Wallet| -> Vec<u16> {
			keys.iter()
				.map(|key| wallet.keys[*key as usize].used)
				.collect()
		};
		// Two of four, three of them the wallet's: the first two of
		// its own sign, and no more.
		let listed = vec![[9; 32], held[0], held[1], held[2]];
		let signed = Condition::Signed {
			by: 2,
			keys: listed.clone(),
		};
		let mut transaction = spending(vec![signed.clone(), Condition::After(1)], 0);
		assert_eq!(wallet.sign(&mut transaction), Ok(2));
		assert_eq!((wanted(&transaction), transaction.signed()), (0, true));
		let Shown::Signers(signers) = &transaction.policies[0].shown[0] else {
			panic!("no signers");
		};
		let places: Vec<bool> = signers.iter().map(Option::is_some).collect();
		assert_eq!(places, [false, true, true, false]);
		assert_eq!(used(&wallet), [1, 1, 0]);
		assert!(
			transaction.policies[0]
				.holds(1, 0, &transaction.cover())
				.is_ok()
		);
		// Nothing more is wanted: nothing is signed.
		assert_eq!(wallet.sign(&mut transaction), Ok(0));
		assert_eq!(used(&wallet), [1, 1, 0]);
		// A leaf that lists no key of the wallet's.
		let others = Condition::Signed {
			by: 1,
			keys: vec![[9; 32]],
		};
		let mut transaction = spending(vec![others], 0);
		assert_eq!(
			(wallet.sign(&mut transaction), wanted(&transaction)),
			(Ok(0), 1)
		);

		// A channel's state: signed with the one-time key of the
		// state's number, which signs that state once.
		let rebind = Condition::Rebind {
			by: 1,
			keys: vec![held[2]],
			channel: [3; 32],
		};
		let leaf = vec![rebind, Condition::State(0)];
		let mut transaction = spending(leaf.clone(), 5);
		assert_eq!(wallet.sign(&mut transaction), Ok(1));
		let Shown::Signers(signers) = &transaction.policies[0].shown[0] else {
			panic!("no signers");
		};
		assert_eq!(signers[0].as_ref().unwrap().1.leaf, 5);
		assert_eq!(used(&wallet), [1, 1, 1 << 5]);
		assert!(transaction.signed());
		assert!(
			transaction.policies[0]
				.holds(1, 0, &transaction.cover())
				.is_ok()
		);
		let mut again = spending(leaf.clone(), 5);
		assert_eq!(wallet.sign(&mut again), Err(Unable::Worn));
		// And no state that a key of sixteen has no one-time key for.
		let mut beyond = spending(leaf, 16);
		assert_eq!(wallet.sign(&mut beyond), Err(Unable::Worn));
		assert_eq!((used(&wallet), wanted(&beyond)), (vec![1, 1, 1 << 5], 1));
		// What is used is kept.
		let read = Wallet::from_records(&wallet.records()).unwrap();
		assert_eq!(used(&read), used(&wallet));
	}

	#[test]
	fn wallet_follows_copied() {
		// The wallet follows what was copied out of the chain for it
		// as it follows the chain itself: block by block, over to
		// another branch, and by reading every output.
		let mut chain = Chain::new(network());
		let (mut wallet, mut twin) = (Wallet::new([1; 32]), Wallet::new([1; 32]));
		// The twin goes by the copy: and has the keys that the wallet
		// has made, which it would have made by doing what the wallet
		// does.
		let copied = |twin: &mut Wallet, wallet: &Wallet, chain: &Chain| {
			while twin.keys() < wallet.keys() {
				twin.derive();
			}
			let (height, trail) = twin.trail();
			let seen = chain.seen(height, &trail);
			twin.follow(&seen)
		};
		let same = |twin: &Wallet, wallet: &Wallet| {
			assert_eq!(twin.at(), wallet.at());
			assert_eq!(
				(&twin.outputs, &twin.trail),
				(&wallet.outputs, &wallet.trail)
			);
		};
		wallet.follow(&chain);
		copied(&mut twin, &wallet, &chain);
		same(&twin, &wallet);
		for _ in 0..3 {
			let to = wallet.address();
			grow(&mut chain, &to, 0, Vec::new());
			assert!(wallet.follow(&chain));
			assert!(copied(&mut twin, &wallet, &chain));
			same(&twin, &wallet);
		}
		assert!(!copied(&mut twin, &wallet, &chain));
		// What is copied: the ids from the first block that the
		// wallet remembers, and no block that it has gone through.
		let (height, trail) = twin.trail();
		let seen = chain.seen(height, &trail);
		assert_eq!((height, trail.len(), seen.height()), (3, 4, 3));
		assert_eq!((seen.at(0), seen.at(3)), (chain.at(0), chain.at(3)));
		assert!(seen.at(4).is_none() && seen.body(&chain.best()).is_none());
		// A block that it has not: with its transactions.
		let payment = wallet.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		let to = wallet.address();
		grow(&mut chain, &to, 0, vec![payment]);
		let seen = chain.seen(height, &trail);
		assert_eq!(seen.body(&chain.best()), chain.body(&chain.best()));
		assert_eq!(seen.next_before(4), chain.next_before(4));
		assert!(seen.body(&chain.at(3).unwrap()).is_none());
		wallet.follow(&chain);
		copied(&mut twin, &wallet, &chain);
		same(&twin, &wallet);
		// Another branch, longer, from the second block: the blocks
		// that are of the chain no longer are taken back, and those
		// of the branch gone through.
		let mut other = Chain::new(network());
		for height in 1..=2 {
			let id = chain.at(height).unwrap();
			let header = *chain.header(&id).unwrap();
			other.take_header(&header, BEGAN + 600 * 5).unwrap();
			other.take_body(&id, chain.body(&id).unwrap()).unwrap();
		}
		for tag in 1..=4 {
			grow(&mut other, &[8; 32], tag, Vec::new());
		}
		for height in 3..=6 {
			let id = other.at(height).unwrap();
			let header = *other.header(&id).unwrap();
			chain.take_header(&header, BEGAN + 600 * 7).unwrap();
			chain.take_body(&id, other.body(&id).unwrap()).unwrap();
		}
		chain.changes();
		assert_eq!(chain.best(), other.best());
		assert!(wallet.follow(&chain));
		assert!(copied(&mut twin, &wallet, &chain));
		same(&twin, &wallet);
		assert_eq!(twin.at(), Some((6, chain.best())));
		// And every output read: from a copy of no blocks at all.
		let mut scanned = Wallet::new([1; 32]);
		while scanned.keys() < wallet.keys() {
			scanned.derive();
		}
		let found = scanned.scan(&chain.seen(0, &[]));
		let mut direct = Wallet::new([1; 32]);
		while direct.keys() < wallet.keys() {
			direct.derive();
		}
		assert_eq!(found, direct.scan(&chain));
		assert_eq!(scanned.outputs, direct.outputs);
		assert_eq!(scanned.at(), Some((6, chain.best())));
		// The transactions of the wallet's that are in no block yet.
		assert!(wallet.sent().is_empty());
		let payment = wallet.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		assert_eq!(wallet.sent(), [payment.id()]);
	}
}
