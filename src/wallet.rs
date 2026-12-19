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
//!
//! A password, set or changed, has the wallet written whole into a file
//! made anew, which takes the old one's place ([`Wallet::set_password`]):
//! the store keeps what it held before, and the secret as it was would
//! else be read from it. Copies of the file made before, and what the
//! disk still has of the old one, are not locked by it.

use crate::aead;
use crate::blake3;
use crate::body::Body;
use crate::chain::{Chain, HIGHEST, Seen, UNDO};
use crate::display;
use crate::error::{Code, Error};
use crate::hash::{Digest, Domain, hash_in};
use crate::name::{Name, Op, REVEAL_FROM, REVEAL_UNTIL, Record};
use crate::names::Names;
use crate::outputs::Outputs;
use crate::payment::{self, Input, MEMO, Output, Transaction};
use crate::phrase;
use crate::platform;
use crate::policy::{self, Condition, Shown};
use crate::pool::{DUST, REPLACEMENT_FEE_PER_UNIT, Weights};
use crate::proofs::{self, BURN_KEY, Beneficiary, Burn, Claim, Paid, Proof, Receipt};
use crate::random::{self, Rng};
use crate::sealed;
use crate::signature::{PLAIN, Public, Secret, Signature};
use crate::slate::Slate;
use crate::slhdsa;
use crate::store::Store;
use crate::subname;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

/// How many of the blocks that the wallet has gone through it
/// remembers, to take them back by: as many as a chain can take back.
pub const TRAIL: usize = 1024;
const _: () = assert!(TRAIL >= UNDO);

/// How many of the transactions that it gave up the wallet keeps, for
/// a block that has one all the same ([`Wallet::given_up`]): the last
/// given up.
const GIVEN_UP_MOST: usize = 64;

/// The tables of the wallet's store ([`Wallet::records`]): what is one
/// of the wallet's (its secret, the height it has come to, and how many
/// keys were found again); its keys, by number; the blocks it went
/// through, by height; its outputs, by position; the payments begun, by
/// slate; the names, by name; what it answered, by key; what it is
/// sending, by id; its list, by row; the commitments to names that it
/// found and knows no name of, by position; and the names under names
/// that it gave, and that it holds, by their points. Numbers that are
/// keys are the greatest byte first, so that they are in their order.
const ONE: &str = "wallet";
const KEYS: &str = "keys";
const TRAIL_OF: &str = "trail";
const OUTPUTS: &str = "outputs";
const BEGUN: &str = "begun";
const NAMES: &str = "names";
const ANSWERED: &str = "answered";
const SENDING: &str = "sending";
const ROWS: &str = "rows";
const UNNAMED: &str = "unnamed";
const GIVEN: &str = "given";
const HELD: &str = "held";
const PAYMENTS: &str = "payments";
const NOTES: &str = "notes";
const LANDED: &str = "landed";
const INVOICES: &str = "invoices";
const PAID_INVOICES: &str = "paid invoices";
/// The other versions of what is sent or landed, by the id of that and
/// their own, one after the other.
const VERSIONS: &str = "versions";
/// What was given up, by its id: the height that the wallet had come
/// to then, and what was sent.
const GIVEN_UP: &str = "given up";
const TABLES: [&str; 19] = [
	ONE,
	KEYS,
	TRAIL_OF,
	OUTPUTS,
	BEGUN,
	NAMES,
	ANSWERED,
	SENDING,
	ROWS,
	UNNAMED,
	GIVEN,
	HELD,
	PAYMENTS,
	NOTES,
	LANDED,
	INVOICES,
	PAID_INVOICES,
	VERSIONS,
	GIVEN_UP,
];

/// What the wallet's store holds, or is to: each table's keys and their
/// values.
type Records = BTreeMap<(&'static str, Vec<u8>), Vec<u8>>;

/// Where a wallet is kept: its store, and what was last written to it,
/// so that what is written next is what has changed and no more; and
/// the file of the store. The store is none while it is let go of and
/// could not be opened again ([`Wallet::kept_anew`]): it is opened again
/// when the wallet is next kept, which fails while it cannot be.
struct Kept {
	store: Option<Store>,
	records: Records,
	path: std::path::PathBuf,
}

/// The `N` bytes that `left` begins with, and `left` after them.
fn take<const N: usize>(left: &mut &[u8]) -> Option<[u8; N]> {
	let (taken, rest) = left.split_at_checked(N)?;
	*left = rest;
	taken.try_into().ok()
}

/// What the key that the wallet's secret is locked under costs to make
/// from a password, by scrypt ([`crate::scrypt`]): `2^17` blocks of
/// eight, once, which is 128 MiB held for the better part of a second.
/// So each guess at the password costs whoever guesses that much memory
/// as well as that much time. (A test's wallet, next to nothing.) The
/// numbers are kept with what is locked, so that they can change.
const COST: (u32, u32, u32) = if cfg!(test) { (4, 1, 1) } else { (17, 8, 1) };

/// The most that a wallet as it is kept may say its key costs: a
/// gibibyte held, and no more times over than a few. A file that says
/// more is no wallet's, and is not opened by doing as it says.
const COST_MOST: u64 = 1 << 30;
const TIMES_MOST: u32 = 4;

/// How many times a password was hashed for the key of a wallet that
/// was locked before its key was made by scrypt, at the most that such
/// a wallet says: it is opened still, and locked the new way when its
/// password is next set.
const ROUNDS_MOST: u32 = 1 << 26;

/// What [`Wallet::open_with`] asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
	/// A password for a wallet that is being made: none, for none.
	New,
	/// The password of a wallet that has one.
	Unlock,
}

/// What a wallet's keys are made from: the entropy of its phrase
/// ([`crate::phrase`]), whose hash is its seed.
type Entropy = [u8; phrase::ENTROPY_BYTES];

/// The wallet's secret, as it is kept: the entropy of its phrase, plain
/// or locked under a password:
///
/// ```text
/// 0 | entropy (16)                                              no password
/// 2 | log n (1) | r (1) | p (1) | salt (16) | nonce (12) | sealed: the entropy, and the tag (16)
/// 1 | rounds (4) | salt (16) | nonce (12) | sealed              as it was locked before
/// ```
///
/// Locked with ChaCha20-Poly1305 ([`crate::aead`]), under a key that
/// scrypt makes of the password and the salt, at the cost that the
/// three numbers say; what is before what is sealed is what the seal
/// is of besides. (Before, the key was the password and the salt hashed
/// `rounds` times, which costs time and no memory: such a wallet is
/// opened still.)
fn seal_secret(entropy: &Entropy, password: &str) -> Result<Vec<u8>, Error> {
	if password.is_empty() {
		return Ok([&[0][..], entropy].concat());
	}
	let salt: [u8; 16] = random::bytes()?;
	let nonce: [u8; aead::NONCE_LEN] = random::bytes()?;
	let (log_n, r, p) = COST;
	let mut out = vec![2, log_n as u8, r as u8, p as u8];
	out.extend(salt);
	out.extend(nonce);
	let key = password_key(password, &salt, COST);
	let sealed = aead::seal(&key, &nonce, &out, entropy);
	out.extend(sealed);
	Ok(out)
}

/// The key that a secret is locked under, of `password`: by scrypt, at
/// the cost `cost`.
fn password_key(password: &str, salt: &[u8], cost: (u32, u32, u32)) -> [u8; 32] {
	let key = crate::scrypt::scrypt(password.as_bytes(), salt, cost, 32);
	key.try_into().expect("thirty-two bytes")
}

/// The key that a secret was locked under before: `password` and the
/// salt, hashed `rounds` times.
fn hashed_key(password: &str, salt: &[u8], rounds: u32) -> [u8; 32] {
	let mut key = hash_in(Domain::Password, &[salt, password.as_bytes()]);
	for _ in 0..rounds {
		key = hash_in(Domain::Password, &[&key]);
	}
	key
}

/// Whether the secret `record` is locked.
fn locked(record: &[u8]) -> bool {
	matches!(record.first(), Some(1 | 2))
}

/// The entropy that the secret `record` is, opened with `password` if it
/// is locked.
fn open_secret(record: &[u8], password: &str) -> Result<Entropy, Error> {
	const HEADER: usize = 1 + 3 + 16 + aead::NONCE_LEN;
	const HEADER_WAS: usize = 1 + 4 + 16 + aead::NONCE_LEN;
	let plain = match record.first() {
		Some(0) => record[1..].to_vec(),
		Some(2) if record.len() > HEADER => {
			let cost = (
				u32::from(record[1]),
				u32::from(record[2]),
				u32::from(record[3]),
			);
			// (Not at any cost that a file says: one that is written
			// over has the node hold what it has not, or work for ever.)
			let held = crate::scrypt::memory(cost.0, cost.1, cost.2);
			let sound = cost.0 >= 1 && cost.1 >= 1 && (1..=TIMES_MOST).contains(&cost.2);
			if !sound || held.is_none_or(|held| held > COST_MOST) {
				return Err(Code::WalletCorrupt.into());
			}
			let nonce = record[20..HEADER].try_into().expect("a nonce");
			let key = password_key(password, &record[4..20], cost);
			let opened = aead::open(&key, &nonce, &record[..HEADER], &record[HEADER..]);
			opened.ok_or(Code::WalletPassword)?
		}
		Some(1) if record.len() > HEADER_WAS => {
			let rounds = u32::from_le_bytes(record[1..5].try_into().expect("four bytes"));
			if rounds > ROUNDS_MOST {
				return Err(Code::WalletCorrupt.into());
			}
			let nonce = record[21..HEADER_WAS].try_into().expect("a nonce");
			let key = hashed_key(password, &record[5..21], rounds);
			let opened = aead::open(&key, &nonce, &record[..HEADER_WAS], &record[HEADER_WAS..]);
			opened.ok_or(Code::WalletPassword)?
		}
		_ => return Err(Code::WalletCorrupt.into()),
	};
	Ok(plain.try_into().map_err(|_| Code::WalletCorrupt)?)
}

/// For how many blocks a slate that the wallet answered is counted as
/// to be paid to it, if no block pays it: as long as a block can be
/// taken back.
pub const ANSWERED_FOR: u32 = UNDO as u32;

/// How many payments to the wallet that it answered and was never paid
/// it keeps, at the most, unless it is told otherwise: waiting to be
/// paid, or given up. Past that, the oldest is let go of: its row, and
/// the key that it was to be paid to, which is made anew. Anyone who
/// knows the wallet's address can ask it to be paid, and asks that are
/// never paid would else be kept without end. (What is paid all the
/// same to one let go of is found, by its memo, as any output of the
/// wallet's is: [`Wallet::by_memo`].)
pub const DEFAULT_UNPAID_MOST: usize = 1000;

/// How long an invoice is open, in seconds, unless the wallet is told
/// otherwise: a week. One that no slate has answered by then is given
/// up ([`Wallet::expire_invoices`]).
pub const DEFAULT_INVOICE_FOR: u64 = 7 * 86_400;

/// How long after its time an invoice is kept, in seconds, once it is
/// paid or given up: thirty days. Until then a slate of its number that
/// comes again is refused as that invoice's; after, it is a slate as any
/// other is.
pub const INVOICES_KEPT: u64 = 30 * 86_400;

/// What the salt of a commitment to a name is made from, with the
/// seed, the name and the hash of the key that is to own it: so that a
/// wallet made again from its phrase, which finds the commitment by
/// its memo, makes the salt again when it is told the name.
const SALT_LABEL: &[u8] = b"tabminer: the salt of a name";

/// What a wallet's seed is made from, with the seed of its phrase and
/// what its network is known by ([`seed_of`]).
const SEED_LABEL: &[u8] = b"tabminer: the seed of a wallet";

/// The seed of the wallet of the phrase of `entropy`, in the network
/// that is known by `network` ([`crate::chain::Network::identity`]).
///
/// Every key is made from it, and so is the tag of every memo: so the
/// wallets of one phrase in two networks have no key in common, and
/// neither takes what is paid to a key of the other's for its own.
/// Nothing in a transaction says which network it is of, and one that
/// is signed in one network would hold in another where the same key
/// had the same amount at the same position: which whoever runs a
/// network of their own can bring about, of a key that they have seen.
/// With keys of its own in each network, the wallet never signs in one
/// for a key that it has in the other.
fn seed_of(entropy: &Entropy, network: &Digest) -> [u8; 32] {
	let of = [SEED_LABEL, &phrase::seed(entropy)[..], &network[..]].concat();
	blake3::hash(&of)
}

/// What a key that is paid to is made from, with the seed and the key's
/// nonce ([`Key`]).
const KEY_LABEL: &[u8] = b"tabminer: a key of the wallet";
/// What the tag of a memo is made from, with the seed and the nonce.
const TAG_LABEL: &[u8] = b"tabminer: the tag of a memo";

/// What the secret of the tag of a payment of an invoice is made from,
/// with the seed and the invoice's number ([`Wallet::pay_invoice`]).
const PAYER_LABEL: &[u8] = b"tabminer: the payer of an invoice";

/// The bytes of a key's nonce: the first of its memo's.
pub const NONCE: usize = 16;
/// The bytes of a memo's tag: the rest of it.
const TAG: usize = MEMO - NONCE;
pub type Nonce = [u8; NONCE];

/// How many one-time keys a key has of each half: those that the
/// wallet that made it signs with, and those that a wallet that found
/// it again does ([`Wallet::leaf`]).
pub const HALF: u32 = 1 << (PLAIN - 1);

/// How many of the keys last given to the miner are remembered: what a
/// block pays to one of them is of the wallet's own making.
const MINING: usize = 64;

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

/// How a key is made, and found again.
///
/// Every key is made from the seed and a nonce that the wallet draws
/// for it: a key to each output, each answer to a slate, what each
/// payment pays back, each block that the miner makes, and each owner
/// of a name, so that no two things are paid to, or own, one key. What
/// is paid to a key has a memo, and so does the record of a name that
/// it owns, in its first bytes, and the commitment to the name: the
/// nonce, and a tag that only the seed makes ([`Wallet::memo`]), which
/// look as random as each other to all but the wallet. A wallet made
/// again from its phrase finds what is its own by those memos: so it
/// looks for nothing past a gap, and its keys have nothing to do with
/// those that any other wallet of the phrase makes.
/// A key of the wallet, as it is kept: what all may know of it, which
/// of its one-time keys have signed, a bit for each, whether anything
/// was ever paid to it, or it was given out, what it is made from, and
/// whether it was found again: with the one-time key of the second
/// half that it is to sign with first.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Key {
	public: Public,
	hash: Digest,
	used: u16,
	paid: bool,
	nonce: Nonce,
	found: Option<u8>,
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

/// A name under a name that the wallet gave ([`crate::subname`]): which,
/// to whom, and the number and the time (in seconds) of the last
/// certificate of it that the wallet signed; and whether that one was
/// passed on to the wallet it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Given {
	pub label: Name,
	pub name: Name,
	pub holder: Digest,
	pub seq: u64,
	pub expires: u64,
	pub given: bool,
}

/// A certificate of a name under a name that the wallet holds: its
/// number, the time it holds until (in seconds), and the certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
	pub seq: u64,
	pub expires: u64,
	pub cert: Vec<u8>,
}

/// A payment by slate that the wallet began and has not finished: its
/// amount and what it is to leave, the secret of its tag
/// ([`crate::proofs::sender_tag`]), its note, and the name it is made
/// to, as it is written.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Begun {
	amount: u64,
	fee: u64,
	secret: [u8; 32],
	note: Vec<u8>,
	name: Vec<u8>,
}

/// A payment that the wallet made by slate, or coins that it burned: to
/// be proven ([`crate::proofs::Proof`]). Its proof is whole once a block
/// has the output and the way up to its state is had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
	/// The proof: of no height, position or way up until it is whole.
	pub proof: Proof,
	/// The height of the block that made the output, and its position:
	/// none, until a block of the chain has it.
	pub landed: Option<(u32, u64)>,
	/// Whether the proof is whole.
	pub proven: bool,
}

impl Payment {
	fn to_bytes(&self) -> Vec<u8> {
		let (made, position) = self.landed.unwrap_or_default();
		let mut bytes = vec![u8::from(self.landed.is_some())];
		bytes.extend(made.to_le_bytes());
		bytes.extend(position.to_le_bytes());
		bytes.push(u8::from(self.proven));
		bytes.extend(self.proof.to_bytes());
		bytes
	}

	fn from_bytes(mut left: &[u8]) -> Option<Self> {
		let landed = take::<1>(&mut left)?[0];
		let made = u32::from_le_bytes(take(&mut left)?);
		let position = u64::from_le_bytes(take(&mut left)?);
		let proven = take::<1>(&mut left)?[0];
		Some(Self {
			proof: Proof::from_bytes(left)?,
			landed: (landed == 1).then_some((made, position)),
			proven: proven == 1,
		})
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
	/// What it is to spend is in a block, but in fewer blocks than it is
	/// to be before it is spent ([`Wallet::min_confirmations`]): so many
	/// more are waited for.
	Young(u32),
	/// A commitment to a name that is in a block, but not so many blocks
	/// ago as a name may be revealed after ([`REVEAL_FROM`]): so many
	/// more are waited for.
	Soon(u32),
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
	/// A note, or what a burn is for, longer than one may be
	/// ([`crate::proofs::MAX_NOTE`]).
	Note,
	/// An answer whose receipt is not of what it says is to be paid, or
	/// is not of the wallet that was to be paid.
	Receipt,
	/// An output that is no unspent one of the wallet's; or one that a
	/// wallet made again from its seed finds, which is not to be swept.
	NotOwned,
	Recoverable,
	/// A slate of the number of an invoice that is answered already, for
	/// another amount or for another payer, or paid, or given up
	/// ([`Wallet::invoice`]): or, of the wallet that pays, one of the
	/// number of an invoice that it is paying already; or, of the wallet
	/// asked to answer, one of the id of a payment that it makes itself.
	Invoiced,
	Expired,
	Paying,
	/// A payment that would spend more than one transaction of the most
	/// bytes that the nodes pass on has room for ([`MOST_BYTES`]): of so
	/// many inputs. It is not made: a smaller one is, or one after the
	/// wallet's outputs are gathered by paying all to itself.
	Large(usize),
}

/// An invoice that the wallet made ([`Wallet::invoice`]): the amount
/// that it asked for (nothing, where the one who pays is to say it),
/// when it is to be paid by, in seconds of the clock, and its row; and,
/// once a slate of it is answered, the tag of that slate's payer
/// ([`crate::proofs::sender_tag`]), whom alone it is answered for from
/// then on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invoiced {
	pub amount: u64,
	pub until: u64,
	pub row: u32,
	pub payer: Option<Digest>,
}

/// What a slate of the number of an invoice of the wallet's is to be
/// ([`Wallet::invoicing`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invoicing {
	/// Answered as that invoice: which is open, and asks what the slate
	/// pays.
	Open,
	/// Answered again as it was: the invoice was answered, and is not
	/// paid, and the slate is of the payer that it was answered for, and
	/// pays what that answer was to be paid. (The answer may have been
	/// lost on its way, and the payer asks again.)
	Again,
	/// Refused: the invoice is paid, or given up, or its time is past,
	/// or the slate is not as it asks, nor of the payer and the amount
	/// that it was answered for.
	Refused,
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
	/// What is in a block, but in fewer blocks than it is to be before it
	/// is spent ([`Wallet::min_confirmations`]): and in how many outputs.
	pub young: u64,
	pub young_outputs: usize,
	/// Of what is unspent: what was paid under a memo that is not the
	/// wallet's, which a wallet made again from its seed would not find
	/// ([`Wallet::sweep_output`]); and in how many outputs.
	pub unrecoverable: u64,
	pub unrecoverable_outputs: usize,
}

/// What a block settled of the wallet's, to be told of
/// ([`Wallet::take_settled`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
	/// A slate that the wallet answered was paid, so much, by the block
	/// of this height.
	Received(u64, u32),
	/// The same, of the invoice of this number ([`Wallet::invoice`]).
	Invoiced([u8; 16], u64, u32),
	/// A transaction of the wallet's, of this id, which paid so much to
	/// others, is in the block of this height.
	Sent(Digest, u64, u32),
	/// A slate that the wallet answered was paid, so much, by the block
	/// of this height: but not as it was answered ([`Stage::Otherwise`]).
	Otherwise(u64, u32),
	/// A transaction of the wallet's, of this id, which paid so much to
	/// others, is in a block of no later than this height ([`Stage::By`]).
	SentBy(Digest, u64, u32),
	/// The block of this height paid the wallet so much, at this
	/// position, under a memo that is not its own: a wallet made again
	/// from its seed would not find it ([`Wallet::sweep_output`]).
	Unrecoverable(u64, u64, u32),
	/// A transaction of the wallet's, of this id, which was to pay so
	/// much to others and was in no block, spent what the block of this
	/// height made: and that block was taken back, so that no block
	/// takes it. It is given up, and what else it spent is the wallet's
	/// to spend again.
	GivenUp(Digest, u64, u32),
	/// Reading all that the chain has ([`Wallet::scan`]) found an output
	/// of the wallet's that the wallet did not have: at this position,
	/// of so much, made by the block of this height.
	Found(u64, u64, u32),
	/// And one that the wallet had as its own to spend is not in the
	/// chain: at this position, of so much. It is the wallet's no more.
	Gone(u64, u64),
	/// How many it found so, and how many it let go, in all: each of
	/// the first [`SCAN_TOLD`] is told of, and the rest are counted.
	Scanned(usize, usize),
}

/// A payment of all that can be spent, as it is to be made
/// ([`Wallet::all`]): what it pays, what it leaves, and of how many
/// inputs; and of what can be spent, how many outputs it leaves out, as
/// there is no room for them beside the rest in one transaction of the
/// most bytes that the nodes pass on ([`MOST_BYTES`]), and what those
/// come to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct All {
	pub paid: u64,
	pub fee: u64,
	pub inputs: usize,
	pub left: usize,
	pub left_amount: u64,
}

/// A key that the wallet can spend from: its number, what it holds in
/// all, and its outputs that it can spend, by position and amount, the
/// largest first ([`Wallet::spendable`]).
type OfKey = (u32, u64, Vec<(u64, u64)>);

/// How many outputs that a scan found, and how many that it let go, are
/// told of one by one: a wallet made again from its phrase finds all
/// that it has, which is not to be a line each.
pub const SCAN_TOLD: usize = 20;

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
/// signed, what it pays to others, what back to the wallet, and what it
/// leaves; and its row of the wallet's list.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sending {
	transaction: Transaction,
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
	/// Coins burned: paid to the key that no key is, to someone's
	/// credit ([`crate::proofs::Burn`]).
	Burn,
	/// A payment to this one that it asked for by an invoice
	/// ([`Wallet::invoice`]): of the amount asked for (nothing, where
	/// the one who pays is to say it), until a slate of the invoice's
	/// number is answered.
	Invoice,
	/// A payment to this wallet itself, to a key of its own that is
	/// given to nothing else: made at once ([`Wallet::pay_own`]), or by a
	/// slate that it began and then answered itself, as a file passed to
	/// itself ([`Wallet::answer_own`]). As a miner gathers what blocks
	/// paid it, each to a key of its own, into fewer outputs.
	Own,
}

impl Kind {
	/// Whether a row of this kind is of a payment that the wallet makes:
	/// to another, or to itself. (Not one made to take another's place.)
	fn pays(self) -> bool {
		matches!(self, Kind::Sent | Kind::Own)
	}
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
	/// Of a slate that the wallet answered: paid, in the block of this
	/// height, the amount it was to be, but not as it was answered (under
	/// another memo). The payer has no proof of it.
	Otherwise(u32),
	/// In a block of no later than this height, which is not known: as a
	/// wallet that reads every output, and has not the blocks, finds a
	/// payment of its own all that it made of which was spent since.
	By(u32),
}

/// Whom a payment that the wallet began online was to: the id of the
/// wallet paid (its address, [`crate::address`]), and the name that it
/// was paid by, if it was paid by one: `@name`, or `label@name`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payee {
	pub id: Digest,
	pub name: Option<Name>,
	pub label: Option<Name>,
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
	/// Of a payment begun online: whom it was to.
	pub to: Option<Payee>,
	/// Of a payment: whether it pays an invoice, whose number is then its
	/// slate's id. (Kept in a table of its own, of the rows that do:
	/// [`PAID_INVOICES`].)
	pub invoice: bool,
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
	/// Of a payment by slate, or a burn: the output that it is to be
	/// proven of, and whose it is ([`crate::proofs`]).
	claim: Option<(Output, Claim)>,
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
			claim: None,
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
	/// What the network that it is of is known by: which its seed is
	/// made with ([`seed_of`]), and which is kept with it, so that it is
	/// not opened by a node of another network.
	network: Digest,
	/// Whether it was made again from its phrase: it then reads all that
	/// the chain has when it first follows it.
	restored: bool,
	/// Its keys, by their numbers: the order that it had them in, which
	/// is its own. And the same, by hash, and by nonce.
	keys: Vec<Key>,
	by_hash: HashMap<Digest, u32>,
	nonces: HashMap<Nonce, u32>,
	/// The commitments to names that are the wallet's by their memos and
	/// that it knows no name of, as a wallet made again from its phrase
	/// finds them: by where each lies, with the height of the block that
	/// made it, the key that is to own the name, and the commitment.
	/// The name is said again to reveal it ([`Wallet::reveal`]).
	unnamed: BTreeMap<u64, (u32, u32, Digest)>,
	/// What it draws nonces from, and the nonces of the keys last given
	/// to the miner ([`MINING`]). (Not kept in the file.)
	chance: Rng,
	mining: VecDeque<Nonce>,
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
	/// finished: each by its id ([`Begun`]).
	begun: BTreeMap<[u8; 16], Begun>,
	/// The payments that it made by slate, and the coins that it burned,
	/// by their rows: to be proven ([`Payment`]). And the notes of rows,
	/// paid and received.
	payments: BTreeMap<u32, Payment>,
	notes: BTreeMap<u32, Vec<u8>>,
	/// The names that the wallet has to do with.
	names: BTreeMap<Name, Named>,
	/// The slates that the wallet answered, which no block has paid
	/// yet: by the key that each is to be paid to, with its amount and
	/// the height that the wallet had come to when it answered.
	answered: BTreeMap<u32, (u64, u32)>,
	/// The invoices that it made, by their numbers ([`Invoiced`]), until
	/// they are let go of a while after their time ([`INVOICES_KEPT`]):
	/// a slate of one of them is answered as that invoice, once.
	invoices: BTreeMap<[u8; 16], Invoiced>,
	/// The names under names that it gave, and the certificates of those
	/// that it holds: by their points.
	given: BTreeMap<Digest, Given>,
	held: BTreeMap<Digest, Held>,
	/// The wallet's transactions that are in no block yet, by their
	/// ids ([`Sending`]).
	sending: BTreeMap<Digest, Sending>,
	/// Those that a block has, of late: by their ids, with the height of
	/// that block. A block taken back has them be sent again
	/// ([`Wallet::back`]), as the node pools them again.
	landed: BTreeMap<Digest, (u32, Sending)>,
	/// Those that a block taken back had, which are sent again: to be
	/// given to the node again ([`Wallet::take_again`]). A block has no
	/// transaction whole, its signatures being in its proof: so only
	/// the wallet that made one can give it again. (Not kept in the
	/// file: a node that starts gives all that is sent again.)
	again: Vec<Digest>,
	/// What the wallet did and was paid, a row each, the first first:
	/// row `n` is at `n - 1`.
	rows: BTreeMap<u32, Row>,
	/// The highest number of a row that was let go of, as one of a
	/// payment to the wallet that was never made ([`Wallet::make_room`]):
	/// no row is given a number again.
	dropped: u32,
	/// Of the last transaction signed to take another's place, while
	/// it is not known whether the node takes it: its id, and the id
	/// of the other, as that one was. (Not kept in the file.)
	replaced: Option<(Digest, Digest, Sending)>,
	/// Of each transaction that is sent, or landed of late, that is one
	/// of several versions of a payment (as one that took the place of
	/// others is, and one whose place another took that a block had
	/// instead): the others, as they were, by their ids, any of which a
	/// block may have instead, as one that had them before it does. A
	/// block taken back has the one it had be sent again, and any of
	/// them may then land. Kept as long as that one is sent or landed.
	versions: HashMap<Digest, Vec<(Digest, Sending)>>,
	/// The transactions that the wallet signed and gave up (as the node
	/// did not take them, or what they spent was in a block taken back),
	/// by their ids: with the height that it had come to then. A block
	/// may have one all the same, as one of a miner that had it, or of a
	/// branch that the chain comes back to: it is then in that block, its
	/// row confirmed and its payment proven, and what took its place, if
	/// anything did, is given up in its turn. Each is kept for [`TRAIL`]
	/// blocks, and [`GIVEN_UP_MOST`] at the most.
	given_up: BTreeMap<Digest, (u32, Sending)>,
	/// What blocks settled of the wallet's that is not yet told of.
	/// (Not kept in the file.)
	settled: Vec<Settled>,
	/// Where it is kept: nowhere, for a wallet that is all in mind.
	kept: Option<Kept>,
	/// In how many blocks, the one that made it counted, what the wallet
	/// spends is to be before it is spent ([`Wallet::min_confirmations`]).
	/// (Not kept in the file: the node says.)
	min_confirmations: u32,
	/// How many payments that it answered and was never paid the wallet
	/// keeps ([`DEFAULT_UNPAID_MOST`]). (Not kept in the file: the node
	/// says.)
	unpaid_most: usize,
	/// What each thing weighs in a fee, and the least output: as the
	/// node's pool asks ([`Wallet::fees`]), so that what the wallet makes
	/// is what its own node takes.
	weights: Weights,
	dust: u64,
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
		Stage::Otherwise(height) => (6, height),
		Stage::By(height) => (7, height),
	};
	bytes.push(stage);
	bytes.extend(number.to_le_bytes());
	// Whom it was to: the id, and the name and label it was paid by,
	// nothing being none.
	bytes.push(u8::from(row.to.is_some()));
	if let Some(to) = row.to {
		bytes.extend(to.id);
		for name in [to.name, to.label] {
			bytes.extend(name.map_or([0; 32], |name| *name.bytes()));
		}
	}
}

/// The most bytes of a transaction that the wallet makes, as it is sent
/// ([`crate::body::encode`]): as many as a node takes and passes on, as
/// it is by default ([`crate::config::DEFAULT_MAX_TX_SIZE`]). It is no
/// rule of the chain, whose blocks hold far more; but one of more would
/// not be passed on by the nodes, and so is not made: a payment of all
/// that can be spent spends as much as fits ([`Wallet::all`]), and one
/// of a set amount that needs more is refused ([`Unable::Large`]).
pub const MOST_BYTES: usize = crate::config::DEFAULT_MAX_TX_SIZE;

/// The bytes that an input adds to a transaction as it is sent, of a key
/// of the height `height`: the key, the amount and the position, and the
/// signature, of so many chains and so many hashes beside.
fn input_bytes(height: usize) -> usize {
	let input = Input {
		key: Public {
			root: [0; 32],
			seed: [0; 16],
			height,
		},
		amount: 0,
		position: 0,
		signature: Signature {
			leaf: 0,
			randomizer: [0; 32],
			chains: vec![[0; 32]; crate::signature::CHAINS],
			beside: vec![[0; 32]; height],
		},
	};
	let with = Transaction {
		inputs: vec![input],
		..Transaction::default()
	};
	crate::pool::size_of(&with) - crate::pool::size_of(&Transaction::default())
}

/// The bytes of a transaction as it is sent, but for its inputs: of
/// `outputs` outputs and change besides, and `operations`, an update
/// among them that is not signed yet counted as it is once signed.
fn bytes_beside(outputs: usize, operations: &[Op]) -> usize {
	let output = Output {
		key: [0; 32],
		amount: 0,
		memo: [0; MEMO],
	};
	let mut operations = operations.to_vec();
	for operation in &mut operations {
		if let Op::Update { key, signature, .. } = operation
			&& signature.chains.is_empty()
		{
			signature.chains = vec![[0; 32]; crate::signature::CHAINS];
			signature.beside = vec![[0; 32]; key.height];
		}
	}
	let transaction = Transaction {
		outputs: vec![output; outputs + 1],
		operations,
		..Transaction::default()
	};
	crate::body::encode(std::slice::from_ref(&transaction)).len()
}

/// How many inputs one transaction of one output, and change, has at the
/// most, of keys of the wallet's ([`MOST_BYTES`]): as many as a payment
/// of all that can be spent spends, where each key holds one output, as
/// a miner's does ([`Wallet::all`]).
pub fn most_inputs() -> usize {
	MOST_BYTES.saturating_sub(bytes_beside(1, &[])) / input_bytes(PLAIN)
}

/// A transaction that the wallet sends, as its file has it: what it pays
/// to others, pays back, and leaves (eight bytes each, the lowest first),
/// its row (four), and the transaction as a block has it.
fn sending_bytes(sending: &Sending) -> Vec<u8> {
	let mut value = sending.paid.to_le_bytes().to_vec();
	value.extend(sending.back.to_le_bytes());
	value.extend(sending.fee.to_le_bytes());
	value.extend(sending.row.to_le_bytes());
	value.extend(crate::body::encode(std::slice::from_ref(
		&sending.transaction,
	)));
	value
}

/// The transaction that `value` is, as [`sending_bytes`] writes it.
fn read_sending(mut left: &[u8]) -> Option<Sending> {
	let paid = u64::from_le_bytes(take(&mut left)?);
	let back = u64::from_le_bytes(take(&mut left)?);
	let fee = u64::from_le_bytes(take(&mut left)?);
	let row = u32::from_le_bytes(take(&mut left)?);
	let mut transactions = crate::body::decode(left)?;
	let transaction = transactions.pop().filter(|_| transactions.is_empty())?;
	Some(Sending {
		transaction,
		paid,
		back,
		fee,
		row,
	})
}

/// A key as the wallet's file has it: what all may know of it; which of
/// its one-time keys signed; whether it was paid to or given out;
/// whether it was found again (0 if not, and if it was, one more than
/// the one-time key of its half that it began with); and its nonce.
fn key_bytes(key: &Key) -> Vec<u8> {
	let mut bytes = [&key.public.root[..], &key.public.seed[..]].concat();
	bytes.push(key.public.height as u8);
	bytes.extend(key.used.to_le_bytes());
	bytes.push(u8::from(key.paid));
	bytes.push(key.found.map_or(0, |start| start + 1));
	bytes.extend(key.nonce);
	bytes
}

/// The memo of the wallet's that a name's record has, in its first
/// bytes ([`Key`]).
fn memo_in(record: &Digest) -> [u8; MEMO] {
	record[..MEMO].try_into().expect("a memo")
}

/// A record's bytes for the owner: `memo` first, and the rest as they
/// are in `rest`.
fn with_memo(memo: &[u8; MEMO], rest: &Digest) -> Digest {
	let mut bytes = *rest;
	bytes[..MEMO].copy_from_slice(memo);
	bytes
}

/// The kinds of rows, in the order of their numbers in the file.
const KINDS: [Kind; 12] = [
	Kind::Sent,
	Kind::Received,
	Kind::Commit,
	Kind::Reveal,
	Kind::Update,
	Kind::Give,
	Kind::Sweep,
	Kind::Cancel,
	Kind::Bump,
	Kind::Burn,
	Kind::Invoice,
	Kind::Own,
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
		6 => Stage::Otherwise(number_of),
		7 => Stage::By(number_of),
		_ => return None,
	};
	let to = match take(left)? {
		[0] => None,
		[1] => {
			let id = take(left)?;
			let name = |left: &mut &[u8]| -> Option<Option<Name>> {
				let bytes: [u8; 32] = take(left)?;
				match bytes == [0; 32] {
					true => Some(None),
					false => Name::from_bytes(&bytes).map(Some),
				}
			};
			let (name, label) = (name(left)?, name(left)?);
			Some(Payee { id, name, label })
		}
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
		to,
		invoice: false,
	})
}

/// What a wallet draws its nonces from: the system's randomness, and
/// the seed. Were the system to give none, which it does wherever the
/// node runs at all, it is the time, to the nanosecond, the process's
/// number and where this is in memory that are mixed in with the seed:
/// so that a wallet of the phrase made elsewhere, or made again here,
/// does not draw the same nonces, and so make the same keys and sign
/// with the same one-time keys.
fn chance(seed: &[u8; 32]) -> Rng {
	let given = random::bytes().unwrap_or_else(|_| {
		let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
		let nanos = now.map_or(0, |now| now.as_nanos());
		let here = &raw const nanos as usize as u64;
		let parts = [
			&nanos.to_le_bytes()[..],
			&std::process::id().to_le_bytes(),
			&here.to_le_bytes(),
		];
		blake3::hash(&parts.concat())
	});
	let mut chance = Rng::from_seed(&given);
	chance.mix(seed);
	chance
}

impl Wallet {
	/// A wallet of a phrase's `entropy`, with no password: with one key,
	/// that has gone through no block, and is kept nowhere. It is of no
	/// network that there is: as the wallets of tests are.
	pub fn new(entropy: Entropy) -> Self {
		Self::new_in(entropy, &[0; 32])
	}

	/// The same, of the network that is known by `network`.
	pub fn new_in(entropy: Entropy, network: &Digest) -> Self {
		let seed = seed_of(&entropy, network);
		let mut wallet = Self {
			seed,
			secret: [&[0][..], &entropy].concat(),
			network: *network,
			restored: false,
			keys: Vec::new(),
			by_hash: HashMap::new(),
			nonces: HashMap::new(),
			unnamed: BTreeMap::new(),
			chance: chance(&seed),
			mining: VecDeque::new(),
			outputs: BTreeMap::new(),
			trail: VecDeque::new(),
			height: 0,
			begun: BTreeMap::new(),
			payments: BTreeMap::new(),
			notes: BTreeMap::new(),
			names: BTreeMap::new(),
			answered: BTreeMap::new(),
			invoices: BTreeMap::new(),
			given: BTreeMap::new(),
			held: BTreeMap::new(),
			sending: BTreeMap::new(),
			landed: BTreeMap::new(),
			again: Vec::new(),
			rows: BTreeMap::new(),
			dropped: 0,
			replaced: None,
			versions: HashMap::new(),
			given_up: BTreeMap::new(),
			settled: Vec::new(),
			kept: None,
			min_confirmations: 1,
			unpaid_most: DEFAULT_UNPAID_MOST,
			weights: Weights::DEFAULT,
			dust: DUST,
		};
		wallet.current();
		wallet
	}

	/// A wallet of a phrase's `entropy`, its secret locked under
	/// `password` (none, if that is empty): with one key, that has gone
	/// through no block, and is kept nowhere.
	pub fn of_phrase(entropy: &Entropy, password: &str) -> Result<Self, Error> {
		Self::of_phrase_in(entropy, &[0; 32], password)
	}

	/// The same, of the network that is known by `network`.
	fn of_phrase_in(entropy: &Entropy, network: &Digest, password: &str) -> Result<Self, Error> {
		let mut wallet = Self::new_in(*entropy, network);
		wallet.secret = seal_secret(entropy, password)?;
		Ok(wallet)
	}

	/// The wallet that the file `path` is, with no password: or, if there
	/// is no such file, a new one ([`Wallet::open_with`]).
	pub fn open(path: &Path) -> Result<Self, Error> {
		Self::open_with(path, &[0; 32], &mut |_| Ok(String::new())).map(|(wallet, _)| wallet)
	}

	/// The wallet that the file `path` is: its password asked of `ask`,
	/// if it has one. Or, if there is no such file, a new one, of a
	/// phrase of entropy that the system gives, under the password that
	/// `ask` gives for it: which is written there, and its phrase given
	/// back, to be shown once.
	///
	/// `network` is what the node's network is known by: a new wallet
	/// is of it, and one that is of another is not opened.
	pub fn open_with(
		path: &Path,
		network: &Digest,
		ask: &mut dyn FnMut(Ask) -> Result<String, Error>,
	) -> Result<(Self, Option<String>), Error> {
		if path.exists() {
			let mut wallet = Self::read(path)?;
			if wallet.network != *network {
				return Err(Code::WalletNetwork.into());
			}
			if wallet.locked() {
				wallet.unlock(&ask(Ask::Unlock)?)?;
			}
			return Ok((wallet, None));
		}
		let entropy: [u8; phrase::ENTROPY_BYTES] = random::bytes()?;
		let mut wallet = Self::of_phrase_in(&entropy, network, &ask(Ask::New)?)?;
		wallet.keep_in(path)?;
		Ok((wallet, Some(phrase::phrase(&entropy))))
	}

	/// A wallet made again from the `entropy` of its phrase, under
	/// `password`, and kept in the file `path`, where there is none yet:
	/// of the network that is known by `network`, whose keys are the
	/// ones that it finds again.
	///
	/// It has come to no block, and reads what the chain has when it
	/// first follows it ([`Wallet::scan`]): the outputs, the names and
	/// the commitments to names whose memos are its own. What it finds
	/// is the wallet's that it was, and nothing in the chain says which
	/// of the keys' one-time keys signed: so they sign from the second
	/// half ([`Wallet::leaf`]), and are not given out again.
	pub fn restore(
		path: &Path,
		network: &Digest,
		entropy: &[u8; phrase::ENTROPY_BYTES],
		password: &str,
	) -> Result<Self, Error> {
		if path.exists() {
			return Err(Code::WalletExists.into());
		}
		let mut wallet = Self::made_again(entropy, network, password)?;
		wallet.keep_in(path)?;
		Ok(wallet)
	}

	/// The same, kept nowhere.
	fn made_again(entropy: &Entropy, network: &Digest, password: &str) -> Result<Self, Error> {
		let mut wallet = Self::of_phrase_in(entropy, network, password)?;
		wallet.keys.clear();
		wallet.by_hash.clear();
		wallet.nonces.clear();
		wallet.restored = true;
		wallet.current();
		Ok(wallet)
	}

	/// Whether the wallet's secret is locked under a password.
	pub fn locked(&self) -> bool {
		locked(&self.secret)
	}

	/// Opens the wallet's secret with `password`: its keys can then be
	/// made, and sign.
	fn unlock(&mut self, password: &str) -> Result<(), Error> {
		self.seed = seed_of(&open_secret(&self.secret, password)?, &self.network);
		Ok(())
	}

	/// The wallet's phrase, with `password`, which is held to its own if
	/// it has one.
	pub fn phrase(&self, password: &str) -> Result<String, Error> {
		Ok(phrase::phrase(&open_secret(&self.secret, password)?))
	}

	/// Locks the wallet's secret under `new`, where it was under `old`
	/// (either of which may be nothing, for no password): and keeps it.
	///
	/// It is kept in a store made anew ([`Wallet::kept_anew`]), and not
	/// written into the one that the wallet has: that one keeps what it
	/// held before, in cells that it has given up and under the meta that
	/// it falls back to, and the secret as it was (plain, or locked under
	/// the password that was) would be read from it by whoever has the
	/// file. What the file was is still on the disk, where the system has
	/// not written over it yet, and in any copy of it: a password set
	/// later does not lock those.
	///
	/// Where the new store has taken the file's place and only the
	/// directory could not be synced to keep its name, the password is
	/// changed all the same, and that error is given as `Ok(Some(..))`:
	/// it is not to be told as unchanged, for the wallet is opened with
	/// the new password from then on.
	pub fn set_password(&mut self, old: &str, new: &str) -> Result<Option<Error>, Error> {
		let entropy = open_secret(&self.secret, old)?;
		let was = std::mem::replace(&mut self.secret, seal_secret(&entropy, new)?);
		let kept = match self.kept.is_some() {
			true => self.kept_anew(),
			false => Ok(None),
		};
		// The secret is as it was, unless the file has the new one: as it
		// has where only its name may not be on the disk yet, which is
		// then said, and not that it is unchanged.
		let secret = (ONE, b"secret".to_vec());
		let has = |kept: &Kept| kept.records.get(&secret) == Some(&self.secret);
		match kept {
			Err(err) if self.kept.as_ref().is_some_and(has) => Ok(Some(err)),
			Err(err) => {
				self.secret = was;
				Err(err)
			}
			Ok(unsynced) => Ok(unsynced),
		}
	}

	/// Keeps the whole wallet, as it is, in a store made for it beside its
	/// file, which then takes the file's place: so that nothing that the
	/// store had before is in the file, nor can be fallen back to. If that
	/// cannot be done, it is kept where it was, as it was. The file is the
	/// one that its path is to, where that is a link ([`fs::canonicalize`]):
	/// it is that file that is made anew, beside itself, and the link
	/// stays, to it.
	///
	/// Where the store's file has taken the place of the other, and the
	/// directory cannot be had to keep its name, the wallet is kept in
	/// the new store all the same: that error is given as `Ok(Some(..))`,
	/// as what is done is done.
	fn kept_anew(&mut self) -> Result<Option<Error>, Error> {
		let path = self
			.kept
			.as_ref()
			.expect("a wallet that is kept")
			.path
			.clone();
		let real = fs::canonicalize(&path)?;
		let beside = real.with_extension("new");
		let _ = fs::remove_file(&beside);
		let records = self.records();
		let written = (|| -> Result<Store, Error> {
			drop(platform::private(&beside)?);
			let mut store = Store::open(&beside)?;
			let mut txn = store.begin();
			for ((table, key), value) in &records {
				txn.put(table, key, value)?;
			}
			txn.commit()?;
			Ok(store)
		})();
		let store = match written {
			Ok(store) => store,
			Err(err) => {
				let _ = fs::remove_file(&beside);
				return Err(err);
			}
		};
		// The store that was is let go of before the other takes its
		// place: where the system holds a lock on a file to all, as
		// Windows does, an open one is not written over.
		let was = self.kept.take().expect("a wallet that is kept");
		let records_was = was.records;
		drop(was.store);
		match fs::rename(&beside, &real) {
			Ok(()) => {
				// (The file is the new one now, whole, whether the name
				// is on the disk yet or not: it is what the wallet is
				// kept in from here on.)
				self.kept = Some(Kept {
					store: Some(store),
					records,
					path,
				});
				let synced = real.parent().map_or(Ok(()), platform::sync_dir);
				Ok(synced.err().map(Error::from))
			}
			Err(err) => {
				drop(store);
				let _ = fs::remove_file(&beside);
				// Kept where it was: and if that cannot be opened again
				// now, it is when the wallet is next kept, which fails
				// until it can be. It is never taken for kept when it
				// is not.
				self.kept = Some(Kept {
					store: Store::open(&path).ok(),
					records: records_was,
					path,
				});
				Err(err.into())
			}
		}
	}

	/// The one-time key that the key of the number `key` is to sign with
	/// next, if it has one left. A key that the wallet made signs from
	/// the first half, the lowest first: once, and as many times again
	/// as what it signed is replaced, the last of them its last. One
	/// that it found again, as a wallet made again from its phrase,
	/// signs from the second half, from a one-time key of it that was
	/// drawn when it was found, and on, round: the wallet that made it
	/// signed from the first, and two wallets made again from the phrase
	/// meet only if they drew the same one-time key to begin with, and
	/// both sign.
	fn leaf(&self, key: u32) -> Option<u32> {
		let key = &self.keys[key as usize];
		Self::leaf_of(key.used, key.found)
	}

	/// The same, of a key that has signed with `used`, and was found again
	/// with `found` the one-time key of its half to begin with, or not.
	fn leaf_of(used: u16, found: Option<u8>) -> Option<u32> {
		let free = |leaf: &u32| used >> leaf & 1 == 0;
		match found {
			None => (0..HALF).find(free),
			Some(start) => (0..HALF)
				.map(|at| HALF + (u32::from(start) + at) % HALF)
				.find(free),
		}
	}

	/// The key of the number `key` has signed what this wallet knows
	/// nothing of: so which of its one-time keys have signed is not
	/// known either. It signs from now on as a key that was found again
	/// does, from the second half, from a one-time key that is drawn:
	/// and with none of the first half, which whoever signed may have
	/// used. (A key holds what was paid to it once, as a rule, and has
	/// then nothing more to sign for: this is for the key that was paid
	/// to again.)
	fn signed_elsewhere(&mut self, key: u32) {
		let drawn = self.drawn();
		let key = &mut self.keys[key as usize];
		key.used |= (1 << HALF) - 1;
		key.found = key.found.or(drawn);
	}

	/// A one-time key of the second half to begin with, drawn.
	fn drawn(&mut self) -> Option<u8> {
		Some(self.chance.bytes::<1>()[0] % HALF as u8)
	}

	/// The secret that the key of `nonce` is made from.
	fn secret_of(&self, nonce: &Nonce) -> Secret {
		let of = [KEY_LABEL, &self.seed[..], nonce].concat();
		Secret::new(&blake3::hash(&of), PLAIN)
	}

	/// The secret that the key of the number `number` is made from.
	fn secret(&self, number: u32) -> Secret {
		self.secret_of(&self.keys[number as usize].nonce)
	}

	/// The memo of what is paid to the key of `nonce`: the nonce, and a
	/// tag of it that only the seed makes.
	fn memo(&self, nonce: &Nonce) -> [u8; MEMO] {
		let tag = blake3::hash(&[TAG_LABEL, &self.seed[..], nonce].concat());
		let mut memo = [0; MEMO];
		memo[..NONCE].copy_from_slice(nonce);
		memo[NONCE..].copy_from_slice(&tag[..TAG]);
		memo
	}

	/// The memo of what is paid to the key of the number `key`, or of
	/// what it owns.
	fn memo_of(&self, key: u32) -> [u8; MEMO] {
		self.memo(&self.keys[key as usize].nonce)
	}

	/// The nonce that `memo` has, if it is a memo of the wallet's.
	fn nonce_in(&self, memo: &[u8; MEMO]) -> Option<Nonce> {
		let nonce: Nonce = memo[..NONCE].try_into().expect("a nonce");
		(self.memo(&nonce) == *memo).then_some(nonce)
	}

	/// Has the wallet have `key`: its number.
	fn insert(&mut self, key: Key) -> u32 {
		let number = self.keys.len() as u32;
		self.by_hash.insert(key.hash, number);
		self.nonces.insert(key.nonce, number);
		self.keys.push(key);
		number
	}

	/// The key of `nonce`, which nothing was paid to, and which the
	/// wallet made, or found again with `found`.
	fn key_of_nonce(&self, nonce: Nonce, found: Option<u8>) -> Key {
		let public = self.secret_of(&nonce).public();
		Key {
			public,
			hash: public.hash(),
			used: 0,
			paid: false,
			nonce,
			found,
		}
	}

	/// Makes a key, of a nonce drawn for it: its number.
	fn derive(&mut self) -> u32 {
		let nonce = self.chance.bytes();
		self.insert(self.key_of_nonce(nonce, None))
	}

	/// The key of what is paid with `memo`, if the memo is the wallet's
	/// and what is paid is to the key of its nonce, which `paid` says of
	/// a key's hash: its number. A key that the wallet has not is had:
	/// made by the wallet, if it was given to the miner, and found again
	/// if not.
	fn by_memo(&mut self, memo: &[u8; MEMO], paid: impl Fn(&Digest) -> bool) -> Option<u32> {
		let nonce = self.nonce_in(memo)?;
		if let Some(number) = self.nonces.get(&nonce).copied() {
			return paid(&self.keys[number as usize].hash).then_some(number);
		}
		let mined = self.mining.iter().position(|given| *given == nonce);
		let found = match mined {
			Some(_) => None,
			None => self.drawn(),
		};
		let mut key = self.key_of_nonce(nonce, found);
		if !paid(&key.hash) {
			return None;
		}
		if let Some(at) = mined {
			self.mining.remove(at);
		}
		key.paid = true;
		Some(self.insert(key))
	}

	/// The number of the current key: the first that the wallet made to
	/// be paid to and has not given out, which is made if there is none.
	fn current(&mut self) -> u32 {
		let free = |key: &Key| key.found.is_none() && !key.paid;
		match self.keys.iter().position(free) {
			Some(at) => at as u32,
			None => self.derive(),
		}
	}

	/// Whether a key of the wallet's that signed an input of
	/// `transaction` can sign no more: so that nothing can take the
	/// transaction's place, but by another key that spends its inputs.
	pub fn last_signed(&self, transaction: &Transaction) -> bool {
		let key = |input: &Input| self.by_hash.get(&input.key.hash()).copied();
		let keys = transaction.inputs.iter().filter_map(key);
		keys.into_iter().any(|key| self.leaf(key).is_none())
	}

	/// The hash of the current key.
	pub fn address(&mut self) -> Digest {
		let current = self.current();
		self.keys[current as usize].hash
	}

	/// What the node's miner is to make a block pay: the hash of a key
	/// made for that block alone, and its memo. The key is not kept
	/// until a block pays it ([`Wallet::follow`]): a block that is not
	/// found costs nothing.
	pub fn mined_to(&mut self) -> (Digest, [u8; MEMO]) {
		let nonce: Nonce = self.chance.bytes();
		let hash = self.key_of_nonce(nonce, None).hash;
		self.mining.push_back(nonce);
		while self.mining.len() > MINING {
			self.mining.pop_front();
		}
		(hash, self.memo(&nonce))
	}

	/// A key given out for a name to be given to ([`Wallet::update`],
	/// at the wallet that has the name): its hash, and the memo for the
	/// name's record to have, by which a wallet made again finds the
	/// name. Another each time.
	pub fn owner_key(&mut self) -> Result<(Digest, [u8; MEMO]), Unable> {
		let key = self.give() as usize;
		if self.save().is_err() {
			self.keys[key].paid = false;
			return Err(Unable::Unkept);
		}
		Ok((self.keys[key].hash, self.memo_of(key as u32)))
	}

	/// How many keys the wallet has.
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

	/// What the chain knows the wallet's output at `position` by: its
	/// commitment, which is of the key that it is paid to and of its
	/// amount ([`payment::commitment`]).
	pub fn commitment_of(&self, position: u64) -> Option<Digest> {
		let owned = self.outputs.get(&position)?;
		let key = self.keys.get(owned.key as usize)?;
		Some(payment::commitment(&key.hash, owned.amount))
	}

	/// The row of the wallet's list that the output at `position` came
	/// of, if one did: that of the payment that it was paid by, or of
	/// the wallet's own transaction that made it, as what one pays back
	/// is made. None, of what a block gave whoever mined it, or of what
	/// was made too long ago for the wallet to have what made it.
	pub fn row_of_output(&self, position: u64) -> Option<u32> {
		let owned = self.outputs.get(&position)?;
		let received = |row: &&Row| matches!(row.kind, Kind::Received | Kind::Invoice);
		let paid = |row: &&Row| received(row) && row.key == Some(owned.key);
		if let Some(row) = self.rows.values().rev().find(paid) {
			return Some(row.number);
		}
		let hash = self.keys.get(owned.key as usize)?.hash;
		let makes = |sending: &&Sending| {
			let mut made = sending.transaction.outputs.iter();
			made.any(|output| output.key == hash && output.amount == owned.amount)
		};
		let landed = self.landed.values().map(|(_, sending)| sending);
		let by = self.sending.values().chain(landed).find(makes)?;
		Some(by.row)
	}

	/// Has the wallet weigh what it makes by `weights`, and make no output
	/// of less than `dust`: as its node's pool asks
	/// ([`crate::pool::Policy`]).
	pub fn fees(&mut self, weights: Weights, dust: u64) {
		(self.weights, self.dust) = (weights, dust);
	}

	/// Has the wallet spend only what is in `confirmations` blocks at the
	/// least, the one that made it counted (one, the least: what is in a
	/// block): and reveal a name only once its commitment is so deep. So
	/// a block that is taken back takes back nothing that was spent of
	/// it, unless as many are.
	pub fn min_confirmations(&mut self, confirmations: u32) {
		self.min_confirmations = confirmations.max(1);
	}

	/// Has the wallet keep `most` payments to it that it answered and was
	/// never paid, at the most (one, the least).
	pub fn unpaid_most(&mut self, most: usize) {
		self.unpaid_most = most.max(1);
	}

	/// Lets go of the oldest payments to the wallet that it answered and
	/// was never paid, waiting or given up, so that there is room for one
	/// more ([`DEFAULT_UNPAID_MOST`]): each row, its note, and what it was
	/// waited for as. Its key, which nothing was paid to, is made anew:
	/// what is paid to it after all is found by its memo.
	fn make_room(&mut self) {
		let unpaid = |row: &&Row| {
			row.kind == Kind::Received
				&& row.slate.is_some()
				&& matches!(row.stage, Stage::Begun | Stage::Cancelled)
		};
		let unpaid: Vec<(u32, Option<u32>)> = (self.rows.values().filter(unpaid))
			.map(|row| (row.number, row.key))
			.collect();
		let over = (unpaid.len() + 1).saturating_sub(self.unpaid_most);
		for (number, key) in unpaid.into_iter().take(over) {
			self.rows.remove(&number);
			self.notes.remove(&number);
			self.dropped = self.dropped.max(number);
			if let Some(key) = key {
				self.answered.remove(&key);
				self.renew(key);
			}
		}
	}

	/// Makes the key of the number `number` anew, of a nonce drawn for
	/// it, if nothing was paid to it, it signed nothing, and no row is to
	/// be paid to it: so that keys that were given and never paid to are
	/// not kept without end.
	fn renew(&mut self, number: u32) {
		let Some(key) = self.keys.get(number as usize) else {
			return;
		};
		let owned = self.outputs.values().any(|owned| owned.key == number);
		let rowed = self.rows.values().any(|row| row.key == Some(number));
		if key.found.is_some() || key.used > 0 || owned || rowed {
			return;
		}
		let (hash, nonce) = (key.hash, key.nonce);
		self.by_hash.remove(&hash);
		self.nonces.remove(&nonce);
		let nonce = self.chance.bytes();
		let fresh = self.key_of_nonce(nonce, None);
		self.by_hash.insert(fresh.hash, number);
		self.nonces.insert(fresh.nonce, number);
		self.keys[number as usize] = fresh;
	}

	/// In how many blocks what a block of the height `made` made is: the
	/// one that made it counted.
	pub fn confirmations(&self, made: u32) -> u32 {
		self.height.saturating_sub(made).saturating_add(1)
	}

	/// Whether what the block of the height `made` made may be spent: is
	/// in as many blocks as it is to be.
	fn ripe(&self, made: u32) -> bool {
		self.confirmations(made) >= self.min_confirmations
	}

	/// How many more blocks there are to be before what the block of the
	/// height `made` made may be spent.
	pub fn waits(&self, made: u32) -> u32 {
		self.min_confirmations
			.saturating_sub(self.confirmations(made))
	}

	/// Why `made` cannot be paid with what may be spent, `all`: too little
	/// of it, or, if what is too new to be spent would be enough, as many
	/// blocks more as the newest of that is to wait.
	fn short(&self, all: u64, made: u64) -> Unable {
		let young = (self.outputs.values())
			.filter(|owned| owned.state == State::Unspent && !self.ripe(owned.made));
		let (more, waits) = young.fold((0u64, 0u32), |(more, waits), owned| {
			(
				more.saturating_add(owned.amount),
				waits.max(self.waits(owned.made)),
			)
		});
		match more > 0 && all.saturating_add(more) > made {
			true => Unable::Young(waits),
			false => Unable::Short(all),
		}
	}

	/// What the wallet has, in sum.
	pub fn balance(&self) -> Balance {
		let mut balance = Balance::default();
		for owned in self.outputs.values() {
			match owned.state {
				State::Unspent if !self.ripe(owned.made) => {
					balance.young = balance.young.saturating_add(owned.amount);
					balance.young_outputs += 1;
				}
				State::Unspent => {
					balance.spendable = balance.spendable.saturating_add(owned.amount);
					balance.outputs += 1;
				}
				State::Sent(_) => balance.locked = balance.locked.saturating_add(owned.amount),
				State::Spent(_) => {}
			}
			if owned.state == State::Unspent && !self.recoverable(owned.key, &owned.memo) {
				balance.unrecoverable = balance.unrecoverable.saturating_add(owned.amount);
				balance.unrecoverable_outputs += 1;
			}
		}
		// (What a payment to itself pays is coming back too.)
		for sending in self.sending.values() {
			let own = self
				.rows
				.get(&sending.row)
				.is_some_and(|row| row.kind == Kind::Own);
			let back = match own {
				true => sending.back.saturating_add(sending.paid),
				false => sending.back,
			};
			balance.pending = balance.pending.saturating_add(back);
		}
		// (Of what others say, in slates: which may say anything.)
		for (amount, _) in self.answered.values() {
			balance.unverified = balance.unverified.saturating_add(*amount);
		}
		balance
	}

	/// The transactions of the wallet's that blocks taken back had, and
	/// that are sent still: to be given to the node again, which tells of
	/// them as it does any. Each once.
	pub fn take_again(&mut self) -> Vec<Transaction> {
		let again = std::mem::take(&mut self.again);
		let sent = |id: &Digest| {
			self.sending
				.get(id)
				.map(|sending| sending.transaction.clone())
		};
		again.iter().filter_map(sent).collect()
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
		let made = |sending: &Sending| {
			let outputs = &sending.transaction.outputs;
			outputs.iter().all(|output| body.made.contains(output))
		};
		// What the wallet gave up, that this block has all the same: it
		// is sent again, as it were, and lands as what is sent does. (One
		// that spends what another that is sent spends is a version of
		// that one.)
		self.given_up_as_versions();
		let late: Vec<Digest> = (self.given_up.iter())
			.filter(|(_, (_, sending))| {
				let mut spends = sending.transaction.spends();
				made(sending) && spends.all(|position| body.spent.contains(&position))
			})
			.map(|(id, _)| *id)
			.collect();
		for late in late {
			let (_, sending) = self.given_up.remove(&late).expect("one given up");
			for position in sending.transaction.spends() {
				if let Some(owned) = self.outputs.get_mut(&position)
					&& owned.state == State::Unspent
				{
					owned.state = State::Sent(late);
				}
			}
			self.sending.insert(late, sending);
		}
		// The rows of the payments whose transactions are in this block:
		// what they paid is what this block makes of those, and of no
		// other transaction that makes the same output.
		let mut landing = Vec::new();
		// (All that it spends is spent first: so that what is let go of
		// a transaction that is not in it, below, is none of that.)
		let mut was_of = Vec::new();
		for spent in &body.spent {
			let Some(owned) = self.outputs.get_mut(spent) else {
				continue;
			};
			let was = std::mem::replace(&mut owned.state, State::Spent(height));
			was_of.push((owned.key, was));
		}
		for (key, was) in was_of {
			// A transaction of the wallet's that it was sending is in
			// this block: or another version of it, one whose place it
			// took or one that took its place, which a miner that had it
			// first put in instead, and which the block's outputs tell.
			// Or neither: what it spends was spent by another, which it
			// is no version of, and it is never to be in a block.
			if let State::Sent(sent) = was
				&& let Some(sending) = self.sending.remove(&sent)
			{
				let others = self.versions.get(&sent);
				let instead = match made(&sending) {
					true => None,
					false => others.and_then(|others| others.iter().position(|(_, was)| made(was))),
				};
				match made(&sending) || instead.is_some() {
					true => {
						let row = self.settle(sent, sending, instead, height);
						landing.extend(self.payment_of(row).map(|(number, _)| number));
					}
					false => {
						self.spent_from_under(sent, sending);
						self.signed_elsewhere(key);
					}
				}
			}
			// And one that the wallet was not sending spent it: another
			// wallet of the phrase's, or this wallet's own, if its file
			// is an older copy that was put back.
			if was == State::Unspent {
				self.signed_elsewhere(key);
			}
		}
		for (position, output) in (next..).zip(&body.made) {
			self.landed(output, height, position, &landing);
			// A commitment to a name is an output too, of no amount,
			// and has a position: which, of one of the wallet's own,
			// is where it is to be revealed from.
			if output.amount == 0 {
				self.committed(&output.key, &output.memo, position, height);
				continue;
			}
			// Paid to a key that the wallet has, or with a memo of its
			// own to a key that it has not yet: as the miner's is, or one
			// of another wallet of the phrase.
			let key = match self.by_hash.get(&output.key) {
				Some(key) => Some(*key),
				None => self.by_memo(&output.memo, |hash| *hash == output.key),
			};
			if let Some(key) = key {
				// (One that a transaction that the wallet sends spends, as
				// one made again by another block of the same, at the same
				// place: it is sent still, and not the wallet's to spend.)
				let state = match self.sent_from(position, key, output.amount) {
					Some(sent) => State::Sent(sent),
					None => State::Unspent,
				};
				let owned = Owned {
					amount: output.amount,
					memo: output.memo,
					made: height,
					key,
					state,
				};
				self.outputs.insert(position, owned);
				self.keys[key as usize].paid = true;
				self.paid_to(key, position, (output.amount, &output.memo), height);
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
		// longer: nor what was sent and landed so long ago.
		let kept = height.saturating_sub(TRAIL as u32);
		self.landed.retain(|_, (landed, _)| *landed > kept);
		self.outputs
			.retain(|_, owned| !matches!(owned.state, State::Spent(spent) if spent <= kept));
	}

	/// The transaction that the wallet is sending that spends what is at
	/// `position`, paid to its key `key`, of `amount`: if one does.
	fn sent_from(&self, position: u64, key: u32, amount: u64) -> Option<Digest> {
		let hash = self.keys.get(key as usize)?.hash;
		let spends = |sending: &Sending| {
			let input = |input: &Input| input.position == position && input.amount == amount;
			(sending.transaction.inputs.iter()).any(|i| input(i) && i.key.hash() == hash)
		};
		let found = self.sending.iter().find(|(_, sending)| spends(sending));
		found.map(|(id, _)| *id)
	}

	/// Gives up each of `doubtful`, a transaction that the wallet was
	/// sending and the height of the block taken back that made something
	/// that it spends, if it is sent still and what it spends is not all
	/// there now, as the wallet's: no block takes it, now or later. What
	/// else it spent is the wallet's to spend, which it would otherwise
	/// never be. (Where the blocks gone over to made the same, at the same
	/// places, it holds still, and is sent still: [`Wallet::sent_from`].)
	fn give_up_lost(&mut self, doubtful: Vec<(Digest, u32)>) {
		for (id, height) in doubtful {
			let Some(sending) = self.sending.get(&id) else {
				continue;
			};
			let inputs = &sending.transaction.inputs;
			let had = |input: &Input| {
				self.outputs.get(&input.position).is_some_and(|owned| {
					owned.amount == input.amount && owned.state == State::Sent(id)
				})
			};
			let named = |position: &u64| {
				self.outputs.contains_key(position)
					|| self.unnamed.contains_key(position)
					|| (self.names.values())
						.any(|named| named.committed.is_some_and(|(at, _)| at == *position))
			};
			let by_key: Vec<u64> = inputs.iter().map(|input| input.position).collect();
			let others: Vec<u64> = (sending.transaction.spends())
				.filter(|at| !by_key.contains(at))
				.collect();
			if inputs.iter().all(had) && others.iter().all(named) {
				continue;
			}
			let paid = sending.paid;
			self.settled.push(Settled::GivenUp(id, paid, height));
			self.again.retain(|again| *again != id);
			self.release(&id);
		}
	}

	/// The output at `position`, of `amount` under `memo`, which the
	/// block of the height `height` made, is paid to the wallet's key
	/// `key`: told of, if it is not found again from the seed; and if a
	/// slate that the wallet answered was to be paid so, that slate is
	/// paid, as it was answered (to the memo of that key) or otherwise.
	fn paid_to(
		&mut self,
		key: u32,
		position: u64,
		(amount, memo): (u64, &[u8; MEMO]),
		height: u32,
	) {
		let recoverable = self.recoverable(key, memo);
		if !recoverable {
			let told = Settled::Unrecoverable(position, amount, height);
			self.settled.push(told);
		}
		let answered = self.answered.get(&key);
		if answered.is_none_or(|(owed, _)| *owed != amount) {
			return;
		}
		self.answered.remove(&key);
		// (Or of a block taken back, paid again.)
		let waits = |row: &&Row| matches!(row.stage, Stage::Begun | Stage::Orphaned);
		let row = (self.rows.values().rev()).find(|row| row.key == Some(key) && waits(row));
		let invoice = row.and_then(|row| row.slate.filter(|_| row.kind == Kind::Invoice));
		let row = row.map(|row| row.number);
		let (told, stage) = match (recoverable, invoice) {
			(true, Some(number)) => (
				Settled::Invoiced(number, amount, height),
				Stage::Confirmed(height),
			),
			(true, None) => (Settled::Received(amount, height), Stage::Confirmed(height)),
			(false, _) => (Settled::Otherwise(amount, height), Stage::Otherwise(height)),
		};
		self.settled.push(told);
		if let Some(row) = row {
			self.staged(row, stage);
		}
	}

	/// Takes back the last block that the wallet went through: what
	/// it paid the wallet is not there, and what it spent is unspent.
	fn back(&mut self) -> Vec<(Digest, u32)> {
		let height = self.height;
		// What this block made of the wallet's, which is no more: by
		// where each was.
		let mut lost: Vec<u64> = (self.outputs.iter())
			.filter(|(_, owned)| owned.made == height)
			.map(|(position, _)| *position)
			.collect();
		let unnamed = self.unnamed.iter();
		lost.extend(
			unnamed
				.filter(|(_, (made, _, _))| *made == height)
				.map(|(position, _)| *position),
		);
		for named in self.names.values_mut() {
			if let Some((position, _)) = named.committed.filter(|(_, made)| *made == height) {
				lost.push(position);
				named.committed = None;
			}
		}
		self.outputs.retain(|_, owned| owned.made != height);
		// What the wallet sent that this block had is sent again: the
		// node pools it again, if it still holds ([`crate::pool`]). What
		// it spent is spent by it, and not the wallet's to spend.
		let again: Vec<Digest> = (self.landed.iter())
			.filter(|(_, (landed, _))| *landed == height)
			.map(|(id, _)| *id)
			.collect();
		let mut resent = Vec::new();
		for id in again {
			let (_, sending) = self.landed.remove(&id).expect("one that landed");
			for position in sending.transaction.spends() {
				if let Some(owned) = self.outputs.get_mut(&position)
					&& owned.state == State::Spent(height)
				{
					owned.state = State::Sent(id);
				}
			}
			resent.push(sending.row);
			self.sending.insert(id, sending);
			self.again.push(id);
		}
		for owned in self.outputs.values_mut() {
			if owned.state == State::Spent(height) {
				owned.state = State::Unspent;
			}
		}
		for row in self.rows.values_mut() {
			if matches!(row.stage, Stage::Confirmed(at) | Stage::Otherwise(at) if at == height) {
				row.stage = match resent.contains(&row.number) {
					true => Stage::Sent,
					false => Stage::Orphaned,
				};
				// What was to be paid to the wallet, which this block paid,
				// is to be paid again: as the payer's node pools it again.
				if let (Kind::Received | Kind::Invoice, Some(key)) = (row.kind, row.key) {
					self.answered.insert(key, (row.amount, height));
				}
			}
		}
		// What the wallet sent, and no block has, that spends what this
		// block made: no block takes it, unless the blocks that are gone
		// over to make the same again, at the same places, as another
		// block of the same transactions does. Which is known once they
		// are gone through ([`Wallet::give_up_lost`]): until then it is
		// as it was.
		let spends_lost = |sending: &Sending| {
			let mut spends = sending.transaction.spends();
			spends.any(|position| lost.contains(&position))
		};
		let doubtful: Vec<(Digest, u32)> = (self.sending.iter())
			.filter(|(_, sending)| spends_lost(sending))
			.map(|(id, _)| (*id, height))
			.collect();
		// A payment's output that this block made is in no block: and a
		// proof against this block, or one after it, is to be made again.
		for payment in self.payments.values_mut() {
			if payment.landed.is_some_and(|(made, _)| made >= height) {
				payment.landed = None;
			}
			if payment.landed.is_none() || payment.proof.at >= height {
				payment.proven = false;
			}
		}
		self.trail.pop_back();
		self.height = height.saturating_sub(1);
		doubtful
	}

	/// The output `output`, which the block of the height `made` made at
	/// `position`: if it is what a payment of the wallet's paid, or a
	/// burn of its burned, and is in no block yet, it is in that one. Only
	/// the payments of the rows `landing` are looked at: those whose own
	/// transaction the block has. Another may make the same output (as
	/// one that pays an invoice again, the first given up, does), and it
	/// is no proof of a payment that what another transaction made is
	/// what it was to make.
	fn landed(&mut self, output: &Output, made: u32, position: u64, landing: &[u32]) {
		for row in landing {
			let Some(payment) = self.payments.get_mut(row) else {
				continue;
			};
			if payment.landed.is_none() && payment.proof.output == *output {
				(payment.landed, payment.proven) = (Some((made, position)), false);
				return;
			}
		}
	}

	/// The transaction `sent`, which the wallet was sending as `sending`,
	/// is in the block of the height `height`: itself, or, if `instead`
	/// is, that of its other versions (`versions`). That one's
	/// row is confirmed, and is given; the row of `sent`, if it is not
	/// that, is given up (one that took the place of the one that landed)
	/// or replaced by it (one whose place it took). It is kept as landed,
	/// with the versions that did not land: so that, its block taken
	/// back, any of them may land instead.
	fn settle(
		&mut self,
		sent: Digest,
		sending: Sending,
		instead: Option<usize>,
		height: u32,
	) -> u32 {
		let mut others = self.versions.remove(&sent).unwrap_or_default();
		let (landed, sending) = match instead.filter(|at| *at < others.len()) {
			Some(at) => {
				let (landed, won) = others.swap_remove(at);
				let stage = match sending.row > won.row {
					true => Stage::Cancelled,
					false => Stage::Replaced(won.row),
				};
				self.staged(sending.row, stage);
				others.push((sent, sending));
				(landed, won)
			}
			None => (sent, sending),
		};
		let row = sending.row;
		self.settled
			.push(Settled::Sent(landed, sending.paid, height));
		self.staged(row, Stage::Confirmed(height));
		self.landed.insert(landed, (height, sending));
		// The versions that did not land are never to: what one of them
		// alone spent, which is held for it still, is the wallet's to
		// spend again.
		for (lost, _) in &others {
			for owned in self.outputs.values_mut() {
				if owned.state == State::Sent(*lost) {
					owned.state = State::Unspent;
				}
			}
		}
		if !others.is_empty() {
			self.versions.insert(landed, others);
		}
		row
	}

	/// Makes whole the proofs of the payments that a block has, whose
	/// outputs `outputs` have where the block put them: the outputs and
	/// the names as they were after the block at the height `at`, which
	/// the proofs are then against ([`crate::proofs::Proof`]). Whether
	/// any was made whole is given.
	pub fn prove(&mut self, at: u32, outputs: &Outputs, names: &Names) -> bool {
		let mut proved = false;
		for payment in self.payments.values_mut() {
			let Some((made, position)) = payment.landed.filter(|_| !payment.proven) else {
				continue;
			};
			let output = payment.proof.output;
			let there = outputs.record(position).is_some_and(|record| {
				let had = (record.commitment, record.memo, record.amount, record.made);
				had == (output.commitment(), output.memo, output.amount, made)
			});
			if !there || made > at {
				continue;
			}
			let proof = &mut payment.proof;
			(proof.made, proof.at, proof.position) = (made, at, position);
			(proof.path, proof.names) = (outputs.beside(position), names.root());
			proof.next = outputs.next();
			payment.proven = true;
			proved = true;
		}
		proved
	}

	/// The heights of the blocks whose outputs and names a payment's
	/// proof waits for: those that made its output, which was spent, or
	/// is no longer where it was, before the wallet came to it.
	pub fn unproven(&self) -> Vec<u32> {
		let mut heights: Vec<u32> = (self.payments.values())
			.filter(|payment| !payment.proven)
			.filter_map(|payment| payment.landed.map(|(made, _)| made))
			.collect();
		heights.sort_unstable();
		heights.dedup();
		heights
	}

	/// The payments that the wallet made by slate, and the coins that it
	/// burned, by their rows.
	pub fn payments(&self) -> &BTreeMap<u32, Payment> {
		&self.payments
	}

	/// The payment of the row `number`: or of the row that it took the
	/// place of, as one that pays a higher fee does. With that row.
	pub fn payment_of(&self, number: u32) -> Option<(u32, &Payment)> {
		let mut number = number;
		for _ in 0..self.rows.len() {
			if let Some(payment) = self.payments.get(&number) {
				return Some((number, payment));
			}
			let row = self.rows.get(&number)?;
			number = row.of?;
		}
		None
	}

	/// What the row `number` was paid for, or burned for, as the slate
	/// or the burn said: nothing, if nothing was said.
	pub fn note(&self, number: u32) -> Option<&[u8]> {
		if let Some(note) = self.notes.get(&number) {
			return Some(note);
		}
		match &self.payment_of(number)?.1.proof.claim {
			Claim::Burn(burn) => Some(burn.purpose.as_bytes()),
			Claim::Payment { note, .. } => Some(note)
				.filter(|note| !note.is_empty())
				.map(|note| &note[..]),
		}
	}

	/// The commitment `commit`, with `memo`, which the block of the
	/// height `height` made at `position`: if it is the wallet's
	/// commitment to a name, that is where it lies, unless one of the
	/// same digest lies before it. (A commitment's digest is for all to
	/// read once a block has it, and anyone may commit to it again, under
	/// any memo: the first is the wallet's, or as good, and a name is
	/// revealed in time by it; a later copy is not to put that off, nor
	/// is taking back the copy's block to take back the wallet's.) One
	/// whose memo is
	/// the wallet's, and whose name it does not know, as a wallet made
	/// again does not, is kept to be revealed when it is told the name.
	fn committed(&mut self, commit: &Digest, memo: &[u8; MEMO], position: u64, height: u32) {
		let own = |named: &&Named| self.commitment(named) == *commit;
		let name = self.names.values().find(own).map(|named| named.name);
		if let Some(named) = name.and_then(|name| self.names.get_mut(&name)) {
			named.committed.get_or_insert((position, height));
			return;
		}
		// (A commitment says nothing that the key could be checked
		// against: the tag of its memo is the seed's all the same.)
		if let Some(key) = self.by_memo(memo, |_| true) {
			self.keys[key as usize].paid = true;
			self.unnamed.insert(position, (height, key, *commit));
		}
	}

	/// The record `record`, which a block gave a name: if its owner
	/// is a key of the wallet's, or of a memo of the wallet's, the name
	/// is one that the wallet has to do with, and that key is never
	/// given out.
	fn owned(&mut self, record: &Record) {
		let owner = |hash: &Digest| *hash == record.owner;
		let key = match self.by_hash.get(&record.owner) {
			Some(key) => Some(*key),
			None => self.by_memo(&memo_in(&record.memo), owner),
		};
		let Some(key) = key else {
			return;
		};
		self.keys[key as usize].paid = true;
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
	/// is of the key's hash and the amount, and by its memo: so an
	/// output with a memo of the wallet's is taken, as is one whose
	/// commitment is of a key that the wallet has, each output tried
	/// against each. A wallet of many keys on a chain of many outputs
	/// is long about it. A name is the wallet's by its owner, or by the
	/// memo of its record; a commitment to one by the memo of its
	/// output ([`Wallet::committed`]).
	pub fn scan(&mut self, chain: &impl Followed) -> usize {
		/// How many positions are read at a time.
		const AT_ONCE: u64 = 1 << 12;
		// What it sends, and each other version of it: each found again
		// by what it makes, if a block has it, at the height of the block
		// that made that. An output that one version makes and no other
		// of its versions does tells which it is that landed; one that
		// they all make, only that one of them did.
		// (An output as the chain's outputs have it: its commitment, memo
		// and amount.)
		type Item = (Digest, [u8; MEMO], u64);
		let item = |output: &Output| (output.commitment(), output.memo, output.amount);
		// What it gave up is looked for too, each by itself (or as a version
		// of what is sent that spends the same): a block may have it all
		// the same. An output that two make that are not versions of one
		// another tells of neither, as one that pays an invoice again
		// makes what the first made.
		// And what landed of late is looked for as well, though it is not
		// to be found: so that an output of what was given up that a
		// payment that landed makes too, as one made again of other
		// coins, tells of neither.
		self.given_up_as_versions();
		let mut made_by: HashMap<Item, Vec<(Digest, Digest)>> = HashMap::new();
		let given_up = (self.given_up.iter()).map(|(id, (_, sending))| (id, sending, None));
		let sent = (self.sending.iter()).map(|(id, sending)| (id, sending, self.versions.get(id)));
		let landed = (self.landed.iter()).map(|(id, (_, sending))| (id, sending, None));
		for (id, sending, others) in sent.chain(given_up).chain(landed) {
			let others = others.into_iter().flatten();
			let all = std::iter::once((id, sending)).chain(others.map(|(v, s)| (v, s)));
			for (version, sent) in all {
				for output in &sent.transaction.outputs {
					made_by
						.entry(item(output))
						.or_default()
						.push((*id, *version));
				}
			}
		}
		// By the id that is sent: the version that landed, if one is told,
		// and the height of the block.
		let mut mined: HashMap<Digest, (Option<Digest>, u32)> = HashMap::new();
		// And of each, the outputs found that it alone makes.
		let mut found: HashSet<(Digest, Item)> = HashSet::new();
		// What the payments of the wallet's paid, where a block has it:
		// whose they are is known once it is known which transactions of
		// the wallet's landed.
		let paid: HashMap<_, ()> = (self.payments.values())
			.filter(|payment| payment.landed.is_none())
			.map(|payment| (item(&payment.proof.output), ()))
			.collect();
		let mut paid_at: HashMap<Item, (u32, u64)> = HashMap::new();
		// What the wallet had, that no block had spent: to tell of what
		// is other than it was.
		let unspent = |outputs: &BTreeMap<u64, Owned>| -> BTreeMap<u64, (u64, u32)> {
			let held = outputs
				.iter()
				.filter(|(_, owned)| !matches!(owned.state, State::Spent(_)));
			held.map(|(position, owned)| (*position, (owned.amount, owned.made)))
				.collect()
		};
		let had = unspent(&self.outputs);
		self.outputs.clear();
		self.unnamed.clear();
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
				let here = (record.commitment, record.memo, record.amount);
				if paid.contains_key(&here) {
					paid_at.entry(here).or_insert((record.made, position));
				}
				for (id, version) in made_by.get(&here).into_iter().flatten() {
					if made_by[&here].iter().any(|(sent, _)| sent != id) {
						continue;
					}
					found.insert((*id, here));
					let of = |(sent, _): &&(Digest, Digest)| sent == id;
					let told = made_by[&here].iter().filter(of).count() == 1;
					let at = mined.entry(*id).or_insert((None, record.made));
					at.1 = at.1.min(record.made);
					if told {
						at.0 = Some(*version);
					}
				}
				// A commitment to a name is of no amount.
				if record.amount == 0 {
					match commits.get(&record.commitment) {
						Some(name) => {
							// (The first, as it is when the blocks come:
							// [`Wallet::committed`].)
							let named = self.names.get_mut(name).expect("a name");
							named.committed.get_or_insert((position, record.made));
						}
						None => {
							self.committed(&record.commitment, &record.memo, position, record.made)
						}
					}
					continue;
				}
				// Paid with a memo of the wallet's, or to a key that it
				// has, under whatever memo.
				let paid =
					|hash: &Digest| payment::commitment(hash, record.amount) == record.commitment;
				let key = match self.by_memo(&record.memo, paid) {
					Some(key) => Some(key),
					None => (self.keys.iter())
						.position(|key| paid(&key.hash))
						.map(|at| at as u32),
				};
				let Some(key) = key else {
					continue;
				};
				let owned = Owned {
					amount: record.amount,
					memo: record.memo,
					made: record.made,
					key,
					state: State::Unspent,
				};
				self.outputs.insert(position, owned);
				self.keys[key as usize].paid = true;
				self.paid_to(key, position, (record.amount, &record.memo), record.made);
			}
			from += AT_ONCE;
		}
		// What it sends, as the chain has it: in a block, if a block made
		// what it makes; still sent, if what it spends is unspent, and
		// that not the wallet's to spend again; else in a block of no
		// later than now, what it made being spent since.
		// (What one that the wallet gave up spent, where all of it is
		// spent now, as it was the wallet's alone to spend: it is in a
		// block, as below, and what else spends any of it never is.)
		let gone_by_given_up: HashSet<u64> = (self.given_up.values().map(|(_, sending)| sending))
			.chain(self.versions.values().flatten().map(|(_, sending)| sending))
			.map(|sending| &sending.transaction)
			.filter(|transaction| {
				let mut spends = transaction.spends().peekable();
				spends.peek().is_some()
					&& spends.all(|at| had.contains_key(&at) && !self.outputs.contains_key(&at))
			})
			.flat_map(|transaction| transaction.spends())
			.collect();
		let ids: Vec<Digest> = self.sending.keys().copied().collect();
		let mut landing = Vec::new();
		for id in ids {
			let spends: Vec<u64> = self.sending[&id].transaction.spends().collect();
			let unspent = spends
				.iter()
				.any(|position| self.outputs.contains_key(position));
			// Never to be in a block: what it spends is spent in part, or
			// by one that the wallet gave up, and no block made what it
			// makes. Its row is as one that was, and what else it spent is
			// the wallet's again. (It is not kept as given up: what it
			// spent being spent, it would be found below as one that a
			// block had.)
			let partly = unspent && spends.iter().any(|at| !self.outputs.contains_key(at));
			let taken = spends.iter().any(|at| gone_by_given_up.contains(at));
			if !mined.contains_key(&id) && (partly || taken) {
				let sending = self.sending.remove(&id).expect("one that is sent");
				self.staged(sending.row, Stage::Cancelled);
				continue;
			}
			let (version, height) = match (mined.get(&id), unspent) {
				(Some((version, made)), _) => (*version, *made),
				(None, true) => {
					for position in spends {
						if let Some(owned) = self.outputs.get_mut(&position) {
							owned.state = State::Sent(id);
						}
					}
					continue;
				}
				// In a block, all that it made spent since: which block is
				// not known, the blocks not being had. It is told so, and
				// not taken for a block that it may not be in.
				(None, false) => {
					let sending = self.sending.remove(&id).expect("one that is sent");
					let height = chain.height();
					self.settled.push(Settled::SentBy(id, sending.paid, height));
					self.staged(sending.row, Stage::By(height));
					continue;
				}
			};
			let sending = self.sending.remove(&id).expect("one that is sent");
			let others = self.versions.get(&id).into_iter().flatten();
			let instead = others
				.enumerate()
				.find(|(_, (was, _))| Some(*was) == version)
				.map(|(at, _)| at);
			let row = self.settle(id, sending, instead, height);
			landing.extend(self.payment_of(row).map(|(number, _)| number));
		}
		// And what it gave up, that a block has all the same. Found as a
		// block that it is in would have it ([`Wallet::take`]): each
		// output that it makes found, and nothing that it spends unspent.
		// Or, as what it made may be spent since, and the chain then has
		// it no more: by what it spent, all of which was the wallet's and
		// unspent before, and is spent now. (Not by what it made alone:
		// anyone may pay the same to the same key, and a payment given up
		// is paid again, as it was, by one that lands. But what the wallet
		// had only the wallet spends; and what else of its own spends the
		// same is a version of what is sent ([`Wallet::given_up_as_versions`]),
		// or another given up.) It is then in the block that made what is
		// found of what it alone makes; and where nothing is, all that it
		// made being spent, in a block of no later than now, as what is
		// sent is told then. Of those given up that spend the same, one
		// found by what it made is the one, and the others are not; where
		// none is, they are not told apart, and none is taken for landed.
		let spent_since = |transaction: &Transaction| {
			let mut spends = transaction.spends().peekable();
			spends.peek().is_some()
				&& spends.all(|at| had.contains_key(&at) && !self.outputs.contains_key(&at))
		};
		let mut late: Vec<(Digest, Option<u32>, Vec<u64>)> = Vec::new();
		for (id, (_, sending)) in &self.given_up {
			let transaction = &sending.transaction;
			let is_found = |output: &Output| found.contains(&(*id, item(output)));
			let whole = transaction.outputs.iter().all(is_found)
				&& !transaction
					.spends()
					.any(|position| self.outputs.contains_key(&position));
			let height = mined.get(id).map(|(_, made)| *made);
			if (whole && height.is_some()) || spent_since(transaction) {
				late.push((*id, height, transaction.spends().collect()));
			}
		}
		let told: Vec<(Digest, Option<u32>)> = (late.iter())
			.filter(|(id, height, spends)| {
				let mut others = (late.iter()).filter(|(other, _, theirs)| {
					other != id && theirs.iter().any(|at| spends.contains(at))
				});
				match height {
					Some(_) => others.all(|(_, theirs, _)| theirs.is_none()),
					None => others.next().is_none(),
				}
			})
			.map(|(id, height, _)| (*id, *height))
			.collect();
		for (id, height) in told {
			let (_, sending) = self.given_up.remove(&id).expect("one given up");
			match height {
				Some(height) => {
					let row = self.settle(id, sending, None, height);
					landing.extend(self.payment_of(row).map(|(number, _)| number));
				}
				None => {
					let height = chain.height();
					self.settled.push(Settled::SentBy(id, sending.paid, height));
					self.staged(sending.row, Stage::By(height));
				}
			}
		}
		// What those paid, where the chain has it.
		for row in landing {
			let Some(payment) = self.payments.get_mut(&row) else {
				continue;
			};
			let at = paid_at.get(&item(&payment.proof.output));
			if let Some((made, position)) = at.filter(|_| payment.landed.is_none()) {
				(payment.landed, payment.proven) = (Some((*made, *position)), false);
			}
		}
		let mut records = Vec::new();
		let own = &mut |_, record: Record| {
			let memo = self.nonce_in(&memo_in(&record.memo)).is_some();
			if memo || self.by_hash.contains_key(&record.owner) {
				records.push(record);
			}
		};
		chain.names().each(0, u128::MAX, own);
		records.iter().for_each(|record| self.owned(record));
		// What is other than the wallet had it: found, or gone.
		let has = unspent(&self.outputs);
		let found: Vec<_> = (has.iter())
			.filter(|(position, of)| had.get(position) != Some(of))
			.collect();
		let gone: Vec<_> = (had.iter())
			.filter(|(position, of)| has.get(position) != Some(of))
			.collect();
		for (position, (amount, made)) in found.iter().take(SCAN_TOLD) {
			self.settled
				.push(Settled::Found(**position, *amount, *made));
		}
		for (position, (amount, _)) in gone.iter().take(SCAN_TOLD) {
			self.settled.push(Settled::Gone(**position, *amount));
		}
		if !found.is_empty() || !gone.is_empty() {
			self.settled.push(Settled::Scanned(found.len(), gone.len()));
		}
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
				wallet.payments.clone(),
			)
		};
		let before = (kept(self), self.names.clone(), more(self));
		// A wallet that has gone through no block begins at the chain's
		// last: new, there is nothing before it, and made again from its
		// phrase, it reads all that the chain has.
		if self.trail.is_empty() && self.restored {
			self.scan(chain);
		}
		if self.trail.is_empty() {
			self.trail = VecDeque::from([chain.best()]);
			self.height = chain.height();
		}
		// Back to a block that the chain has.
		let mut doubtful = Vec::new();
		while self
			.trail
			.back()
			.is_some_and(|id| chain.at(self.height) != Some(*id))
		{
			doubtful.extend(self.back());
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
		self.give_up_lost(doubtful);
		self.prove(chain.height(), chain.outputs(), chain.names());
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
		// One of which nothing is sent any longer, and which no block
		// has: what it spent is gone, with a block taken back that made
		// it. It is given up, and is not to be sent again.
		// (Kept a while all the same: the block may come back.)
		let gone: Vec<Digest> = (self.sending.keys())
			.filter(|id| !sent(id))
			.copied()
			.collect();
		for id in gone {
			let sending = self.sending.remove(&id).expect("one that is sent");
			let row = sending.row;
			self.give_up(id, sending);
			for (version, sending) in self.versions.remove(&id).into_iter().flatten() {
				self.give_up(version, sending);
			}
			let stage = self.rows.get(&row).map(|row| row.stage);
			if stage == Some(Stage::Sent) {
				self.staged(row, Stage::Cancelled);
			}
		}
		let (sending, landed) = (&self.sending, &self.landed);
		self.versions
			.retain(|id, _| sending.contains_key(id) || landed.contains_key(id));
		let height = self.height;
		// What was given up longer ago than a block can be taken back is
		// no longer looked for.
		self.given_up
			.retain(|_, (at, _)| at.saturating_add(TRAIL as u32) > height);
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
		self.unnamed
			.retain(|_, (made, _, _)| made.saturating_add(REVEAL_UNTIL) >= height);
	}

	/// The row of what was to be paid to the key `key`, and is not:
	/// given up.
	fn unexpected(&mut self, key: u32) {
		let row = self
			.rows
			.values()
			.rev()
			.find(|row| row.key == Some(key) && row.stage == Stage::Begun);
		if let Some(row) = row.map(|row| row.number) {
			self.staged(row, Stage::Cancelled);
		}
	}

	/// Has the row `number` stand at `stage`.
	fn staged(&mut self, number: u32, stage: Stage) {
		if let Some(row) = self.rows.get_mut(&number) {
			row.stage = stage;
		}
	}

	/// A new row, of `kind`, standing at `stage`: its number is given.
	fn row(&mut self, kind: Kind, amount: u64, fee: u64, stage: Stage) -> u32 {
		let last = self.rows.keys().next_back().copied().unwrap_or(0);
		let number = last.max(self.dropped) + 1;
		self.rows.insert(
			number,
			Row {
				number,
				kind,
				amount,
				fee,
				slate: None,
				transaction: None,
				key: None,
				of: None,
				stage,
				to: None,
				invoice: false,
			},
		);
		number
	}

	/// The payment of the slate `id`, begun online, was answered by the
	/// wallet `holder`: which, of one to a name under a name, is the
	/// wallet that the name was found to be.
	pub fn answered_by(&mut self, id: &[u8; 16], holder: Digest) {
		let Some(number) = self.row_of_slate(id) else {
			return;
		};
		if let Some(to) = self
			.rows
			.get_mut(&number)
			.expect("a row that is there")
			.to
			.as_mut()
		{
			to.id = holder;
			let _ = self.save();
		}
	}

	/// The payment of the slate `id`, begun online, was to `to`: as its
	/// row says from then on.
	pub fn paying(&mut self, id: &[u8; 16], to: Payee) {
		if let Some(number) = self.row_of_slate(id) {
			self.rows.get_mut(&number).expect("a row that is there").to = Some(to);
			let _ = self.save();
		}
	}

	/// What the wallet did and was paid, a row each, the first first.
	pub fn rows(&self) -> Vec<Row> {
		self.rows.values().copied().collect()
	}

	/// The row of the number `number`, if the wallet has it.
	pub fn row_of(&self, number: u32) -> Option<Row> {
		self.rows.get(&number).copied()
	}

	/// The row of the payment by slate `id` that the wallet began: the
	/// last of them, where it began one of that id again (as an invoice
	/// is paid again, the first given up). Only a row of a payment that
	/// the wallet makes is one: the id of a slate is the payer's to draw,
	/// or the payee's (an invoice's number), and is known to the other,
	/// who may send the wallet a slate of it as a payment to it, whose
	/// row is then of the same id and is no row of this payment.
	fn row_of_slate(&self, id: &[u8; 16]) -> Option<u32> {
		self.rows
			.values()
			.rev()
			.find(|row| row.kind.pays() && row.slate == Some(*id))
			.map(|row| row.number)
	}

	/// Whether the wallet makes, or made, a payment by the slate `id`:
	/// begun, or finished and not given up. A slate of that id that comes
	/// to the wallet is of the one it pays, and is not money to it.
	fn paying_slate(&self, id: &[u8; 16]) -> bool {
		let paying =
			|row: &Row| row.kind.pays() && row.slate == Some(*id) && row.stage != Stage::Cancelled;
		self.begun.contains_key(id) || self.rows.values().any(paying)
	}

	/// Begins a payment by slate: of `amount`, leaving `fee`, which is
	/// had in all now, of what the wallet would spend for it now; for
	/// `note`, and to the name `name` as it is written (nothing, of a
	/// payment to an address). The wallet has that much to spend, though
	/// nothing is set aside for it: and remembers that it began this, to
	/// finish it once. The slate has the tag of a secret drawn for this
	/// payment alone ([`crate::proofs::sender_tag`]).
	pub fn begin(
		&mut self,
		amount: u64,
		fee: Fee,
		note: &[u8],
		name: &[u8],
	) -> Result<Slate, Unable> {
		self.begin_as(None, amount, fee, note, name, false)
	}

	/// [`Wallet::begin`], to pay the invoice of the number `number`
	/// ([`crate::address::Invoice`]): the slate has that id, by which the
	/// wallet paid knows what it is paid for. An invoice that the wallet
	/// is paying, or has paid, is not paid again. The secret of the
	/// slate's tag is made from the seed and the invoice's number, and
	/// not drawn: the invoice is answered for one payer, by that tag, and
	/// a payment of it begun again, as when its answer was lost, is of the
	/// same payer.
	pub fn pay_invoice(
		&mut self,
		number: [u8; 16],
		amount: u64,
		fee: Fee,
	) -> Result<Slate, Unable> {
		if self.paying_slate(&number) {
			return Err(Unable::Paying);
		}
		self.begin_as(Some(number), amount, fee, b"", b"", true)
	}

	/// [`Wallet::begin`], of the id `id` if one is given, else of one drawn
	/// of the system's chance: and its row marked as paying the invoice of
	/// that number, if `invoice`.
	fn begin_as(
		&mut self,
		id: Option<[u8; 16]>,
		amount: u64,
		fee: Fee,
		note: &[u8],
		name: &[u8],
		invoice: bool,
	) -> Result<Slate, Unable> {
		if amount == 0 {
			return Err(Unable::Amount);
		}
		let shown = display::is_plain(note) && display::is_plain(name);
		if note.len() > proofs::MAX_NOTE || name.len() > proofs::MAX_PAID_AS || !shown {
			return Err(Unable::Note);
		}
		let fee = self.choose(amount, 1, &[], fee)?.fee;
		let id = match id {
			Some(id) => id,
			None => {
				let random = platform::seed().map_err(|_| Unable::Unkept)?;
				random[..16].try_into().expect("sixteen bytes")
			}
		};
		// (Of an invoice, the same each time that the wallet pays it: so
		// that, its answer lost and the payment begun again, it is of the
		// payer that the invoice was answered for, and is answered again.)
		let secret: [u8; 32] = match invoice {
			true => blake3::hash(&[PAYER_LABEL, &self.seed[..], &id[..]].concat()),
			false => self.chance.bytes(),
		};
		let begun = Begun {
			amount,
			fee,
			secret,
			note: note.to_vec(),
			name: name.to_vec(),
		};
		self.begun.insert(id, begun);
		let row = self.row(Kind::Sent, amount, fee, Stage::Begun);
		let made = self.rows.get_mut(&row).expect("a row that is there");
		(made.slate, made.invoice) = (Some(id), invoice);
		if !note.is_empty() {
			self.notes.insert(row, note.to_vec());
		}
		if self.save().is_err() {
			self.begun.remove(&id);
			self.notes.remove(&row);
			self.rows.remove(&row);
			return Err(Unable::Unkept);
		}
		let tag = proofs::sender_tag(&self.online_id(), &secret);
		Ok(Slate::begun(id, (amount, fee), tag, note, name))
	}

	/// Answers a slate that another wallet began: with the hash of a
	/// key that is given to nothing else ([`Wallet::give`]), and a
	/// receipt for what is then to be paid ([`crate::proofs::Receipt`]).
	///
	/// The slate's name, if it says it is paid to one, is signed for
	/// only if it is the wallet's own: a name whose value, on the chain,
	/// is the wallet's address (`value`), or a name under a name whose
	/// certificate the wallet holds, signed by whom the name stands for,
	/// which goes in the answer. Else the answer says no name.
	pub fn answer(
		&mut self,
		slate: &Slate,
		value: &dyn Fn(&Name) -> Option<Digest>,
		now: u64,
	) -> Result<Slate, Unable> {
		let (answer, digest) = self.answer_unsigned(slate, value, now)?;
		let receipt = Receipt::signed(&self.identity(), &digest);
		Ok(Slate {
			receipt: Some(receipt),
			..answer
		})
	}

	/// Whether the wallet began a payment by the slate `id`, and has not
	/// finished it: so that a slate of that id that it is given as a file
	/// to answer may be its own, paid to itself ([`Wallet::answer_own`]).
	pub fn began(&self, id: &[u8; 16]) -> bool {
		self.begun.contains_key(id)
	}

	/// Answers `slate`, which this wallet began and has not finished, as a
	/// payment to itself: passed to itself as a file, to be finished as any
	/// slate is ([`Wallet::finish`]). It is answered with a key of its own
	/// that is given to nothing else (the same, where it was answered so
	/// before), and kept on the row that the payment was begun on, which
	/// is then of a payment to itself ([`Kind::Own`]): no row of a payment
	/// to it is made, and nothing is waited for as paid to it. What the
	/// receipt is to sign is given, as of [`Wallet::answer_unsigned`].
	///
	/// This is for whoever is given the slate as a file, and chose it:
	/// never for a slate that comes over the network, which, of a payment
	/// that the wallet makes, is of the one it pays, and is refused
	/// ([`Unable::Paying`]). The slate is to be as it was begun (of its
	/// amount, fee, note and tag, which only this wallet makes), and to no
	/// other wallet named: one begun online to another is not answered so.
	pub fn answer_own(&mut self, slate: &Slate) -> Result<(Slate, Digest), Unable> {
		if slate.to.is_some() {
			return Err(Unable::Answered);
		}
		let begun = self.begun.get(&slate.id).ok_or(Unable::Unknown)?;
		let tag = proofs::sender_tag(&self.online_id(), &begun.secret);
		let same = (begun.amount, begun.fee, &begun.note) == (slate.amount, slate.fee, &slate.note);
		if !same || slate.tag != tag || !begun.name.is_empty() || !slate.name.is_empty() {
			return Err(Unable::Changed);
		}
		let number = self.row_of_slate(&slate.id).ok_or(Unable::Unknown)?;
		let row = self.rows[&number];
		let id = self.online_id();
		if row.invoice || row.to.is_some_and(|to| to.id != id) {
			return Err(Unable::Changed);
		}
		let was = self.rows.clone();
		let key = match row.key {
			Some(key) => key,
			None => self.give(),
		};
		let made = self.rows.get_mut(&number).expect("a row that is there");
		made.kind = Kind::Own;
		made.key = Some(key);
		made.to = Some(Payee {
			id,
			name: None,
			label: None,
		});
		if self.save().is_err() {
			if row.key.is_none() {
				self.keys[key as usize].paid = false;
			}
			self.rows = was;
			return Err(Unable::Unkept);
		}
		let output = Output {
			key: self.keys[key as usize].hash,
			amount: slate.amount,
			memo: self.memo_of(key),
		};
		let paid = Paid {
			output: &output,
			slate: &slate.id,
			tag: &slate.tag,
			note: &slate.note,
			name: &[],
		};
		let digest = paid.digest();
		let answer = Slate {
			to: Some(output.key),
			memo: output.memo,
			name: Vec::new(),
			receipt: None,
			bundle: Vec::new(),
			..slate.clone()
		};
		Ok((answer, digest))
	}

	/// Whether the wallet has answered a slate of the id `id`, of no
	/// invoice: one that comes to it again, of whoever sends it, is the
	/// same payment. (One of an invoice is as [`Wallet::invoicing`] says.)
	pub fn answered_slate(&self, id: &[u8; 16]) -> bool {
		let of = |row: &&Row| row.kind == Kind::Received && row.slate == Some(*id);
		self.rows.values().any(|row| of(&row))
	}

	/// The invoice that a slate of the id `id` is of, if the wallet made
	/// one of that number and keeps it ([`Wallet::invoice`]).
	pub fn invoice_of(&self, id: &[u8; 16]) -> Option<Invoiced> {
		self.invoices.get(id).copied()
	}

	/// What `slate` is to be, at `now` in seconds of the clock, if it is
	/// of the number of an invoice that the wallet keeps: as
	/// [`Wallet::answer`] would do with it, which asks again.
	pub fn invoicing(&self, slate: &Slate, now: u64) -> Option<Invoicing> {
		let invoiced = self.invoices.get(&slate.id)?;
		if slate.to.is_some() || slate.amount == 0 {
			return Some(Invoicing::Refused);
		}
		Some(match self.invoice_answer(invoiced, slate, now) {
			Ok(None) => Invoicing::Open,
			Ok(Some(_)) => Invoicing::Again,
			Err(_) => Invoicing::Refused,
		})
	}

	/// How `slate`, of the number of the invoice `invoiced`, is answered
	/// at `now`: anew (nothing), or with the key that it was answered
	/// with before (that key's number); or why it is not.
	///
	/// An invoice is for one payment, by the one it was given to: it is
	/// answered once, while it is open, for the amount that it asks, on
	/// its own row, and the tag of that slate's payer is kept with it. A
	/// slate of it that comes again after, of that payer (the same tag)
	/// and for what it was answered for, while that answer waits to be
	/// paid, is answered again with the same key: so the payer whose
	/// answer was lost on the way, and who asks again, is answered, and
	/// it is the one payment still. A slate of any other payer is never
	/// answered: the answer, and the receipt with it, would be of the
	/// output that the first pays, and a proof that one paid who never
	/// did. Nor is a slate of another amount: of an invoice that asks no
	/// amount, that would be a payment to the key that is not what was
	/// waited for, and the invoice not shown as paid. Once it is paid, or
	/// given up, no slate of it is answered.
	///
	/// And what its receipt is of is the invoice's, and nothing that a
	/// slate says: an invoice is paid with no note but its own, and to
	/// no name ([`Wallet::pay_invoice`]). A slate of another note, or of
	/// a name, is not answered, the first or again: so every answer of
	/// an invoice signs the same receipt, and the one output is the
	/// proof of one payment, for what the invoice is for.
	fn invoice_answer(
		&self,
		invoiced: &Invoiced,
		slate: &Slate,
		now: u64,
	) -> Result<Option<u32>, Unable> {
		let row = self.rows.get(&invoiced.row).ok_or(Unable::Invoiced)?;
		if row.stage != Stage::Begun {
			return Err(Unable::Invoiced);
		}
		let own = self.notes.get(&invoiced.row).map_or(&[][..], Vec::as_slice);
		if !slate.name.is_empty() || !(slate.note.is_empty() || slate.note == own) {
			return Err(Unable::Note);
		}
		if let Some(key) = row.key {
			let owed = self.answered.get(&key).map(|(owed, _)| *owed);
			let same = owed == Some(slate.amount) && invoiced.payer == Some(slate.tag);
			return match same {
				true => Ok(Some(key)),
				false => Err(Unable::Invoiced),
			};
		}
		if now >= invoiced.until {
			return Err(Unable::Expired);
		}
		if invoiced.amount != 0 && invoiced.amount != slate.amount {
			return Err(Unable::Amount);
		}
		Ok(None)
	}

	/// Makes an invoice: for `amount` (or nothing, where the one who pays
	/// is to say how much), for `note`, open until `until`, in seconds of
	/// the clock. It is a row of its own, waiting, with the note; and its
	/// number is drawn of the system's chance, to be written in the
	/// invoice ([`crate::address::Invoice`]) and to be the id of the slate
	/// that pays it. Its number, and its row's.
	pub fn invoice(
		&mut self,
		amount: u64,
		note: &[u8],
		until: u64,
	) -> Result<([u8; 16], u32), Unable> {
		if note.len() > proofs::MAX_NOTE || !display::is_plain(note) {
			return Err(Unable::Note);
		}
		let random = platform::seed().map_err(|_| Unable::Unkept)?;
		let mut number = [0; 16];
		number.copy_from_slice(&random[..16]);
		let taken = self.rows.values().any(|row| row.slate == Some(number));
		if self.invoices.contains_key(&number) || taken {
			return Err(Unable::Unkept);
		}
		let row = self.row(Kind::Invoice, amount, 0, Stage::Begun);
		self.rows.get_mut(&row).expect("a row that is there").slate = Some(number);
		if !note.is_empty() {
			self.notes.insert(row, note.to_vec());
		}
		let invoiced = Invoiced {
			amount,
			until,
			row,
			payer: None,
		};
		self.invoices.insert(number, invoiced);
		if self.save().is_err() {
			self.invoices.remove(&number);
			self.notes.remove(&row);
			self.rows.remove(&row);
			return Err(Unable::Unkept);
		}
		Ok((number, row))
	}

	/// Gives up the invoices whose time is past at `now`, in seconds of
	/// the clock, that no slate has answered; and lets go of those whose
	/// time was past long ago ([`INVOICES_KEPT`]) and that wait for
	/// nothing. The rows of those given up.
	pub fn expire_invoices(&mut self, now: u64) -> Vec<u32> {
		let mut expired = Vec::new();
		let mut gone = Vec::new();
		for (number, invoiced) in &self.invoices {
			let row = self.rows.get(&invoiced.row);
			let open = row.is_some_and(|row| row.stage == Stage::Begun && row.key.is_none());
			let waits = row.is_some_and(|row| row.stage == Stage::Begun);
			if open && now >= invoiced.until {
				expired.push(invoiced.row);
			} else if !waits && now >= invoiced.until.saturating_add(INVOICES_KEPT) {
				gone.push(*number);
			}
		}
		if expired.is_empty() && gone.is_empty() {
			return expired;
		}
		let was = (self.rows.clone(), self.invoices.clone());
		for row in &expired {
			self.staged(*row, Stage::Cancelled);
		}
		for number in &gone {
			self.invoices.remove(number);
		}
		if self.save().is_err() {
			(self.rows, self.invoices) = was;
			return Vec::new();
		}
		expired
	}

	/// [`Wallet::answer`], but for the receipt: the answer with none,
	/// and what the receipt is to sign ([`Receipt::signed`]). A signature
	/// is a third of a second and more to make, and is made by whoever
	/// asks, with the wallet let go of.
	pub fn answer_unsigned(
		&mut self,
		slate: &Slate,
		value: &dyn Fn(&Name) -> Option<Digest>,
		now: u64,
	) -> Result<(Slate, Digest), Unable> {
		if slate.to.is_some() {
			return Err(Unable::Answered);
		}
		// (Nor more than there will ever be: a slate says what whoever sent
		// it likes, and what it says is summed as told of.)
		if slate.amount == 0 || u128::from(slate.amount) > crate::chain::issued(HIGHEST) {
			return Err(Unable::Amount);
		}
		// Of a payment that the wallet makes: the one it pays sends it,
		// and it is no payment to the wallet.
		if self.paying_slate(&slate.id) {
			return Err(Unable::Paying);
		}
		// Of an invoice: as [`Wallet::invoice_answer`] says.
		let invoiced = self.invoices.get(&slate.id).copied();
		let again = match &invoiced {
			Some(invoiced) => self.invoice_answer(invoiced, slate, now)?,
			None => None,
		};
		let (name, bundle) = self.paid_as(&slate.name, value, now);
		let current = match again {
			// (Nothing is kept anew: the key, its row and what it waits
			// for are as they were.)
			Some(key) => key as usize,
			None => self.answer_kept(slate, invoiced)?,
		};
		let output = Output {
			key: self.keys[current].hash,
			amount: slate.amount,
			memo: self.memo_of(current as u32),
		};
		let paid = Paid {
			output: &output,
			slate: &slate.id,
			tag: &slate.tag,
			note: &slate.note,
			name: &name,
		};
		let digest = paid.digest();
		let answer = Slate {
			to: Some(output.key),
			memo: output.memo,
			name,
			receipt: None,
			bundle,
			..slate.clone()
		};
		Ok((answer, digest))
	}

	/// Gives the key that `slate` is answered with, which is answered
	/// anew (of the invoice `invoiced`, if it is of one): held to be paid
	/// so, on its row, and kept in the wallet's file. The key's number.
	fn answer_kept(&mut self, slate: &Slate, invoiced: Option<Invoiced>) -> Result<usize, Unable> {
		if invoiced.is_none() {
			self.make_room();
		}
		let was = self.rows.clone();
		let current = self.give() as usize;
		let answered = (slate.amount, self.height);
		self.answered.insert(current as u32, answered);
		let row = match invoiced {
			// (Of that payer alone from now on.)
			Some(invoiced) => {
				if let Some(kept) = self.invoices.get_mut(&slate.id) {
					kept.payer = Some(slate.tag);
				}
				invoiced.row
			}
			None => self.row(Kind::Received, slate.amount, slate.fee, Stage::Begun),
		};
		let made = self.rows.get_mut(&row).expect("a row that is there");
		(made.amount, made.fee) = (slate.amount, slate.fee);
		made.key = Some(current as u32);
		made.slate = Some(slate.id);
		// (The note of an invoice is the wallet's own, and stays.)
		let noted = invoiced.is_none() && !slate.note.is_empty();
		if noted {
			self.notes.insert(row, slate.note.clone());
		}
		if self.save().is_err() {
			self.keys[current].paid = false;
			self.answered.remove(&(current as u32));
			if noted {
				self.notes.remove(&row);
			}
			if let Some(invoiced) = invoiced {
				self.invoices.insert(slate.id, invoiced);
			}
			self.rows = was;
			return Err(Unable::Unkept);
		}
		Ok(current)
	}

	/// The name on the chain that whether a slate is paid to the wallet's
	/// own name goes by, where it says `said` that it is paid to
	/// ([`Wallet::answer`]): the name itself, or the one that a name
	/// under a name is under. So that what that name stands for is looked
	/// up before the wallet is taken, and not with it.
	pub fn paid_name(said: &[u8]) -> Option<Name> {
		let said = std::str::from_utf8(said).ok()?;
		match said.strip_prefix('@') {
			Some(name) => Name::new(name),
			None => subname::split(said).map(|(_, name)| name),
		}
	}

	/// The name `said` (as it is written) that a slate says it is paid
	/// to, if it is the wallet's own, at the time `now` (in seconds): with
	/// the certificate of a name under a name. Nothing, if it is not.
	fn paid_as(
		&self,
		said: &[u8],
		value: &dyn Fn(&Name) -> Option<Digest>,
		now: u64,
	) -> (Vec<u8>, Vec<u8>) {
		let none = (Vec::new(), Vec::new());
		let Ok(said) = std::str::from_utf8(said) else {
			return none;
		};
		let id = self.online_id();
		if let Some(name) = said.strip_prefix('@') {
			let own = Name::new(name).is_some_and(|name| value(&name) == Some(id));
			return match own {
				true => (said.as_bytes().to_vec(), Vec::new()),
				false => none,
			};
		}
		let Some((label, name)) = subname::split(said) else {
			return none;
		};
		let held = self.held.get(&subname::point(&label, &name));
		let cert = held.and_then(|held| Some((subname::read(&held.cert, now)?, &held.cert)));
		match cert {
			Some((cert, bytes)) if cert.holder == id && value(&name) == Some(cert.by) => {
				(said.as_bytes().to_vec(), bytes.clone())
			}
			_ => none,
		}
	}

	/// Finishes a payment by slate, which is answered: a transaction
	/// that pays what the answer says ([`Wallet::pay`]). The slate is
	/// one that this wallet began and has not finished, of the amount,
	/// fee, tag and note that it began it with, and to the name it began
	/// it to or none: and is then finished, so that the answer pays once.
	/// Its receipt is to be of what it says is paid, by `to`'s key, where
	/// the wallet to be paid is known (online): of a slate passed as a
	/// file, by whichever wallet answered it. The wallet's own word is
	/// kept with the receipt, for the payment's proof. If the node does
	/// not take the transaction, the slate is to be begun again as it
	/// was ([`Wallet::reopen`]).
	pub fn finish(&mut self, slate: &Slate, to: Option<Digest>) -> Result<Transaction, Unable> {
		let (digest, receipt) = self.finishing(slate, to)?;
		let payer = receipt.answered(&self.identity(), &digest);
		self.finish_signed(slate, to, (digest, payer.ok_or(Unable::Receipt)?))
	}

	/// What finishing the payment of `slate` is to sign, and the receipt
	/// that it is to hold to that ([`Receipt::answered`]): if the slate is
	/// one that this wallet began, and as it began it. A signature is a
	/// third of a second and more to check and make, and is made by
	/// whoever asks, with the wallet let go of: and the payment then
	/// finished with it ([`Wallet::finish_signed`]).
	pub fn finishing(
		&self,
		slate: &Slate,
		to: Option<Digest>,
	) -> Result<(Digest, Receipt), Unable> {
		let key = slate.to.ok_or(Unable::Unanswered)?;
		let begun = self.begun.get(&slate.id).ok_or(Unable::Unknown)?;
		let tag = proofs::sender_tag(&self.online_id(), &begun.secret);
		let named = slate.name.is_empty() || slate.name == begun.name;
		let same = (begun.amount, begun.fee, &begun.note) == (slate.amount, slate.fee, &slate.note);
		if !same || slate.tag != tag || !named {
			return Err(Unable::Changed);
		}
		let paid = Output {
			key,
			amount: slate.amount,
			memo: slate.memo,
		};
		let signed = Paid {
			output: &paid,
			slate: &slate.id,
			tag: &tag,
			note: &slate.note,
			name: &slate.name,
		};
		let receipt = slate.receipt.clone().ok_or(Unable::Receipt)?;
		let whose = to.is_none_or(|to| receipt.signer() == to);
		if key == BURN_KEY || !whose {
			return Err(Unable::Receipt);
		}
		Ok((signed.digest(), receipt))
	}

	/// [`Wallet::finish`], with the wallet's own word over the payment
	/// made already, `payer`, for what [`Wallet::finishing`] said was to
	/// be signed, `digest`: which is what the slate is still to come to.
	pub fn finish_signed(
		&mut self,
		slate: &Slate,
		to: Option<Digest>,
		(digest, payer): (Digest, Receipt),
	) -> Result<Transaction, Unable> {
		let key = slate.to.ok_or(Unable::Unanswered)?;
		let begun = self.begun.get(&slate.id).ok_or(Unable::Unknown)?.clone();
		let tag = proofs::sender_tag(&self.online_id(), &begun.secret);
		let named = slate.name.is_empty() || slate.name == begun.name;
		let same = (begun.amount, begun.fee, &begun.note) == (slate.amount, slate.fee, &slate.note);
		if !same || slate.tag != tag || !named {
			return Err(Unable::Changed);
		}
		let paid = Output {
			key,
			amount: slate.amount,
			memo: slate.memo,
		};
		let signed = Paid {
			output: &paid,
			slate: &slate.id,
			tag: &tag,
			note: &slate.note,
			name: &slate.name,
		};
		let receipt = slate.receipt.clone().ok_or(Unable::Receipt)?;
		let whose = to.is_none_or(|to| receipt.signer() == to);
		if key == BURN_KEY || !whose || signed.digest() != digest {
			return Err(Unable::Receipt);
		}
		let claim = Claim::Payment {
			secret: begun.secret,
			slate: slate.id,
			note: slate.note.clone(),
			name: slate.name.clone(),
			bundle: slate.bundle.clone(),
			receipt: receipt.clone(),
			payer,
		};
		// Finished, in the same writing of the file that keeps what
		// it spends as sent.
		self.begun.remove(&slate.id);
		let signing = Signing {
			kind: Kind::Sent,
			paid: slate.amount,
			back: 0,
			fee: slate.fee,
			slate: Some(slate.id),
			replacing: None,
			claim: Some((paid, claim)),
		};
		let made = self.spend(vec![paid], Vec::new(), Fee::Total(slate.fee), signing);
		match made {
			Ok(_) => {
				// Of a slate passed as a file: whom it paid, by its
				// receipt.
				if let Some(row) = self.row_of_slate(&slate.id) {
					let own = (self.rows[&row].key).map(|at| self.keys[at as usize].hash);
					let row = self.rows.get_mut(&row).expect("a row that is there");
					// Taken as a payment to itself ([`Wallet::answer_own`]),
					// but finished with an answer that pays another: as by
					// a copy of its own slate that a payee gave it, and it
					// received. It is a payment to whoever signed that
					// answer, and the row says so, and not that it is its
					// own.
					if row.kind == Kind::Own && own != Some(key) {
						row.kind = Kind::Sent;
						row.to = None;
					}
					if row.to.is_none() {
						row.to = Some(Payee {
							id: receipt.signer(),
							name: None,
							label: None,
						});
					}
				}
			}
			Err(_) => drop(self.begun.insert(slate.id, begun)),
		}
		made
	}

	/// Burns `amount`, leaving `fee`: an output that nobody can spend,
	/// to the credit of `beneficiary`, for `purpose`
	/// ([`crate::proofs::Burn`]). It is proven as a payment is.
	pub fn burn(
		&mut self,
		amount: u64,
		purpose: &str,
		beneficiary: Beneficiary,
		fee: Fee,
	) -> Result<Transaction, Unable> {
		if amount == 0 {
			return Err(Unable::Amount);
		}
		if purpose.len() > proofs::MAX_NOTE || !display::is_plain(purpose.as_bytes()) {
			return Err(Unable::Note);
		}
		let burn = Burn {
			beneficiary,
			nonce: self.chance.bytes(),
			purpose: purpose.to_string(),
		};
		let output = burn.output(amount);
		let signing = Signing {
			claim: Some((output, Claim::Burn(burn))),
			..Signing::of(Kind::Burn, amount)
		};
		self.spend(vec![output], Vec::new(), fee, signing)
	}

	/// Has `slate` be one that the wallet began and has not finished:
	/// as when the transaction that finished it was not taken, and
	/// what it spent is the wallet's again ([`Wallet::release`]).
	pub fn reopen(&mut self, slate: &Slate) {
		let Some(number) = self.row_of_slate(&slate.id) else {
			return;
		};
		// What finished it before is given up for good: the row is begun
		// again, to be finished anew.
		self.given_up
			.retain(|_, (_, given_up)| given_up.row != number);
		let payment = self.payments.remove(&number);
		if let Some(Claim::Payment {
			secret, note, name, ..
		}) = payment.map(|payment| payment.proof.claim)
		{
			let begun = Begun {
				amount: slate.amount,
				fee: slate.fee,
				secret,
				note,
				name,
			};
			self.begun.insert(slate.id, begun);
		}
		let row = self.rows.get_mut(&number).expect("a row that is there");
		(row.transaction, row.stage) = (None, Stage::Begun);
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
	pub fn identity(&self) -> slhdsa::SecretKey {
		sealed::identity(&self.seed)
	}

	/// What that key is made of ([`sealed::identity_of`]): for whoever
	/// makes it with the wallet let go of, which is a tenth of a second's
	/// work and more the first time.
	pub fn identity_seed(&self) -> [u8; 32] {
		sealed::identity_seed(&self.seed)
	}

	/// The wallet's address online: the id of its key on the message
	/// layer, which is what a name of its stands for unless it is told
	/// otherwise.
	pub fn online_id(&self) -> Digest {
		sealed::id_of(self.identity().public_key())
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

	/// A transaction that pays `amount` to the wallet itself, leaving
	/// `fee`: to a key of its own that is given to nothing else, under its
	/// memo, so that a wallet made again from its seed finds it; with
	/// change, if any, as any payment has ([`Wallet::spend`]). No slate,
	/// and no other party: its row is of its own kind ([`Kind::Own`]). So
	/// a wallet of many outputs, as a miner's, each of a key of its own,
	/// gathers them into one: of all that can be spent, as many as one
	/// transaction of the most bytes that the nodes pass on has room for
	/// ([`Wallet::all`]), so that it is gathered in as few as may be.
	pub fn pay_own(&mut self, amount: u64, fee: Fee) -> Result<Transaction, Unable> {
		if amount == 0 {
			return Err(Unable::Amount);
		}
		let key = self.give();
		let paid = Output {
			key: self.keys[key as usize].hash,
			amount,
			memo: self.memo_of(key),
		};
		let made = self.spend(vec![paid], Vec::new(), fee, Signing::of(Kind::Own, amount));
		if made.is_err() {
			// (Given to nothing, after all: it was not kept so.)
			self.keys[key as usize].paid = false;
		}
		made
	}

	/// What the wallet can spend now, by key, the keys that hold the
	/// most first: each key that can sign ([`Wallet::signs_to_spend`]),
	/// with what it holds in all and its outputs that are unspent and
	/// ripe, by position and amount, the largest first.
	fn spendable(&self) -> Vec<OfKey> {
		let mut held: BTreeMap<u32, Vec<(u64, u64)>> = BTreeMap::new();
		for (position, owned) in &self.outputs {
			if owned.state == State::Unspent && self.ripe(owned.made) {
				let of_key = held.entry(owned.key).or_default();
				of_key.push((*position, owned.amount));
			}
		}
		let mut by_sum: Vec<OfKey> = (held.into_iter())
			.filter(|(key, _)| self.signs_to_spend(*key))
			.map(|(key, mut outputs)| {
				outputs.sort_by_key(|(position, amount)| (std::cmp::Reverse(*amount), *position));
				let sum =
					(outputs.iter()).fold(0u64, |sum, (_, amount)| sum.saturating_add(*amount));
				(key, sum, outputs)
			})
			.collect();
		by_sum.sort_by_key(|(key, sum, _)| (std::cmp::Reverse(*sum), *key));
		by_sum
	}

	/// Whether the key `key` is to sign for what it holds: it has a
	/// one-time key left to sign with, and one more besides if it owns a
	/// name, or is to. That one is kept back for the name's update: the
	/// owner of a name is in its record for all to read, with its memo,
	/// and whoever will can pay it as often as he likes, and so have the
	/// wallet sign for what it holds as often.
	fn signs_to_spend(&self, key: u32) -> bool {
		let of = &self.keys[key as usize];
		let half = match of.found {
			None => 0..HALF,
			Some(_) => HALF..2 * HALF,
		};
		let free = half.filter(|leaf| of.used >> leaf & 1 == 0).count();
		let owns = self.names.values().any(|named| named.key == key);
		free > usize::from(owns)
	}

	/// Of `outputs` of the key `key`, the largest first, as many as there
	/// is room for in `room` bytes, with what they hold and their bytes,
	/// `plain` being what one input of a key of the height that the
	/// wallet's keys are adds ([`input_bytes`]). All of them where there
	/// is room, as a key signs once for all that it spends: and where
	/// there is not, as for a key paid more outputs than one transaction
	/// has room for, the largest, and what is small is left. (It is not
	/// for whoever pays a key many small outputs to keep the wallet from
	/// what it holds.)
	fn fitting(
		&self,
		key: u32,
		outputs: &[(u64, u64)],
		room: usize,
		plain: usize,
	) -> (Vec<u64>, u64, usize) {
		let each = self.inputs_bytes(key, 1, plain).max(1);
		let count = outputs.len().min(room / each);
		let taken = &outputs[..count];
		let sum = (taken.iter()).fold(0u64, |sum, (_, amount)| sum.saturating_add(*amount));
		let positions = taken.iter().map(|(position, _)| *position).collect();
		(positions, sum, count * each)
	}

	/// The bytes that `count` outputs of the key `key` add to a
	/// transaction as its inputs, `plain` being what one of a key of the
	/// height that the wallet's keys are adds ([`input_bytes`]).
	fn inputs_bytes(&self, key: u32, count: usize, plain: usize) -> usize {
		let each = match self.keys[key as usize].public.height {
			PLAIN => plain,
			height => input_bytes(height),
		};
		count.saturating_mul(each)
	}

	/// What a payment of all that can be spent pays, and leaves, at `fee`:
	/// in one output, with no change ([`All`]). Of the keys that hold the
	/// most first, as many of their outputs as there is room for in one
	/// transaction of the most bytes that the nodes pass on
	/// ([`MOST_BYTES`], with room for change, as [`Wallet::choose`] counts
	/// it): of a key of more outputs than there is room for, the largest
	/// ([`Wallet::fitting`]). So a wallet of many outputs is gathered in
	/// as few payments as may be. What is left out is said, to be paid by
	/// another payment once this one is in a block.
	pub fn all(&self, fee: Fee) -> Result<All, Unable> {
		let (mut sum, mut inputs, mut left, mut left_amount) = (0u64, 0usize, 0usize, 0u64);
		let room = MOST_BYTES.saturating_sub(bytes_beside(1, &[]));
		let (plain, mut bytes) = (input_bytes(PLAIN), 0usize);
		for (key, of_key, outputs) in &self.spendable() {
			// (Of a key of more outputs than there is room for, those
			// that there is room for, as what then chooses what it
			// spends, which goes by the same order and room, takes them:
			// [`Wallet::choose`].)
			let (taken, taken_sum, more) = self.fitting(*key, outputs, room - bytes, plain);
			left += outputs.len() - taken.len();
			left_amount = left_amount.saturating_add(of_key - taken_sum);
			sum = sum.saturating_add(taken_sum);
			inputs += taken.len();
			bytes += more;
		}
		let leaves = fee.of(self.weights.of(inputs, 1));
		match sum.checked_sub(leaves).filter(|paid| *paid >= self.dust) {
			Some(paid) => Ok(All {
				paid,
				fee: leaves,
				inputs,
				left,
				left_amount,
			}),
			None => Err(self.short(sum, 0)),
		}
	}

	/// The keys whose outputs a transaction that makes `outputs`
	/// outputs of `made` in all (and change, if any), with `operations`,
	/// and leaving `fee`, is to spend all that is unspent of: as many as
	/// it must, and one at the least, those that hold the most first, of
	/// those that have a one-time key left to sign with: within the most
	/// bytes of a transaction that the nodes pass on ([`MOST_BYTES`]), a
	/// key of more outputs than there is room for passed over. If those
	/// are not enough, and all would be, the payment is too large for one
	/// transaction ([`Unable::Large`]). Change of less than the least
	/// output is left with the fee.
	fn choose(
		&self,
		made: u64,
		outputs: usize,
		operations: &[Op],
		fee: Fee,
	) -> Result<Chosen, Unable> {
		let room = MOST_BYTES.saturating_sub(bytes_beside(outputs, operations));
		let operations: u64 = operations
			.iter()
			.map(|operation| self.weights.of_operation(operation))
			.sum();
		let by_sum = self.spendable();
		let all: u64 = by_sum
			.iter()
			.fold(0, |all, (_, sum, _)| all.saturating_add(*sum));
		// What it leaves, of so many inputs, with change or without.
		let weights = self.weights;
		let leaves = |inputs: usize, change: bool| {
			fee.of(weights.of(inputs, outputs + usize::from(change)) + operations)
		};
		let needs = |inputs: usize, change: bool| made.checked_add(leaves(inputs, change));
		// Of inputs of no more than `most` bytes: all of a key's outputs
		// where there is room for them, and of a key of more than there
		// is room for, the largest first, as many as the payment needs
		// ([`Wallet::fitting`]).
		let plain = input_bytes(PLAIN);
		let pick = |most: usize| {
			let (mut keys, mut sum, mut inputs, mut bytes) = (Vec::new(), 0u64, 0, 0usize);
			for (key, _, outputs) in &by_sum {
				if !keys.is_empty() && needs(inputs, true).is_some_and(|needed| sum >= needed) {
					break;
				}
				let (mut taken, mut of_key, mut more) =
					self.fitting(*key, outputs, most - bytes, plain);
				if taken.is_empty() {
					continue;
				}
				if taken.len() < outputs.len() {
					let each = more / taken.len();
					let (mut count, mut had) = (0, 0u64);
					for (_, amount) in &outputs[..taken.len()] {
						count += 1;
						had = had.saturating_add(*amount);
						if needs(inputs + count, true).is_some_and(|needed| sum + had >= needed) {
							break;
						}
					}
					taken.truncate(count);
					(of_key, more) = (had, count * each);
				}
				sum = sum.saturating_add(of_key);
				inputs += taken.len();
				bytes += more;
				keys.push((*key, taken));
			}
			(keys, sum, inputs)
		};
		let enough = |keys: &[(u32, Vec<u64>)], sum: u64, inputs: usize| {
			!keys.is_empty() && needs(inputs, false).is_some_and(|needed| sum >= needed)
		};
		// As many as one transaction that the nodes pass on has room for,
		// as a payment of all that can be spent is made ([`Wallet::all`]).
		// If they are not enough, it is said whether all would be: then
		// the payment is to be made smaller, or the wallet's outputs
		// gathered first; else there is not enough.
		let (keys, sum, inputs) = pick(room);
		if !enough(&keys, sum, inputs) {
			let (wider, more, count) = pick(usize::MAX);
			return Err(match enough(&wider, more, count) {
				true => Unable::Large(count),
				false if !wider.is_empty() && needs(count, false).is_none() => Unable::Amount,
				false => self.short(all, made),
			});
		}
		let with = needs(inputs, true).ok_or(Unable::Amount)?;
		if sum >= with && sum - with >= self.dust {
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
			return Err(self.short(all, made));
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
		let chosen = self.choose(made, outputs.len(), &operations, fee)?;
		// What it makes besides: the rest, to a key given to nothing
		// else: lest a slate that it answers before a block has this be
		// answered with the same key, and the one taken for the other.
		if chosen.change > 0 {
			let current = self.give();
			outputs.push(Output {
				key: self.keys[current as usize].hash,
				amount: chosen.change,
				memo: self.memo_of(current),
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
		mut signing: Signing,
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
			let Some(leaf) = Self::leaf_of(of_key.used, of_key.found) else {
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
			let Op::Update {
				record,
				was,
				key,
				signature,
			} = operation
			else {
				continue;
			};
			let signer = self.by_hash.get(&key.hash()).copied();
			if let Some(signer) = signer.filter(|_| signature.chains.is_empty()) {
				*signature = self
					.secret(signer)
					.sign(signature.leaf, &record.to_sign(was));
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
				self.rows.get_mut(&row).expect("a row that is there").slate = signing.slate;
				row
			}
		};
		self.replaced = None;
		if let Some(old) = signing.replacing
			&& let Some(replaced) = self.sending.remove(&old)
		{
			self.staged(replaced.row, Stage::Replaced(row));
			self.rows.get_mut(&row).expect("a row that is there").of = Some(replaced.row);
			let mut before = self.versions.remove(&old).unwrap_or_default();
			before.push((old, replaced.clone()));
			self.versions.insert(id, before);
			self.replaced = Some((id, old, replaced));
		}
		let kept = self.rows.get_mut(&row).expect("a row that is there");
		(kept.transaction, kept.stage, kept.fee) = (Some(id), Stage::Sent, signing.fee);
		// What is to be proven of it, once a block has it.
		let claimed = signing.claim.take().is_some_and(|(output, claim)| {
			let proof = Proof {
				made: 0,
				at: 0,
				position: 0,
				output,
				path: vec![[0; 32]; crate::outputs::HEIGHT],
				names: [0; 32],
				next: 0,
				claim,
			};
			let payment = Payment {
				proof,
				landed: None,
				proven: false,
			};
			self.payments.insert(row, payment);
			true
		});
		let sending = Sending {
			transaction: transaction.clone(),
			paid: signing.paid,
			back: signing.back,
			fee: signing.fee,
			row,
		};
		self.sending.insert(id, sending);
		if self.save().is_err() {
			if claimed {
				self.payments.remove(&row);
			}
			(self.keys, self.outputs, self.sending, self.rows) = was;
			return Err(Unable::Unkept);
		}
		Ok(transaction)
	}

	/// The row `number`, or that of the transaction or slate whose id
	/// begins with the digits `said` (enough of them to be no other's).
	pub fn row_said(&self, said: &str) -> Option<Row> {
		if let Ok(number) = said.parse::<u32>()
			&& let Some(row) = self.rows.get(&number)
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
		let mut fits = self.rows.values().filter(of);
		let row = fits.next()?;
		fits.next().is_none().then_some(*row)
	}

	/// The transactions of the wallet's that are in no block yet, as
	/// they were signed: to be given to the pool again, as when the node
	/// starts.
	pub fn unconfirmed(&self) -> Vec<Transaction> {
		self.sending
			.values()
			.map(|sending| sending.transaction.clone())
			.collect()
	}

	/// The transaction of the row `number`, as it was signed, to be
	/// sent again: it is in no block yet.
	pub fn resend(&self, number: u32) -> Result<Transaction, Unable> {
		let (_, sending) = self.sending_of(number)?;
		Ok(sending.transaction.clone())
	}

	/// The transaction in no block yet of the row `number`, and its id.
	fn sending_of(&self, number: u32) -> Result<(Digest, &Sending), Unable> {
		let row = self.rows.get(&number).ok_or(Unable::Unpending)?;
		match row.stage {
			Stage::Confirmed(_) | Stage::Otherwise(_) | Stage::By(_) => {
				return Err(Unable::Landed);
			}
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
		let sent = sending.transaction.clone();
		let weight = self.weights.weigh(&sent);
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
			Some(left) if left >= self.dust => {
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
			claim: None,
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
		if let Some(mut before) = self.versions.remove(&new) {
			before.retain(|(was, _)| *was != old);
			if !before.is_empty() {
				self.versions.insert(old, before);
			}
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
		let row = *self.rows.get(&number).ok_or(Unable::Unpending)?;
		match (row.kind, row.stage) {
			(_, Stage::Confirmed(_) | Stage::By(_)) => Err(Unable::Landed),
			// An invoice that no slate has answered is given up; one that
			// was answered is waited for no longer, as any payment asked
			// of the wallet. (What is paid all the same is found by its
			// key, or its memo.)
			(Kind::Invoice, Stage::Begun) if row.key.is_none() => {
				let was = self.rows.clone();
				self.staged(number, Stage::Cancelled);
				if self.save().is_err() {
					self.rows = was;
					return Err(Unable::Unkept);
				}
				Ok(None)
			}
			(Kind::Received | Kind::Invoice, Stage::Begun) => {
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
				let weight = self.weights.of(spends.len(), 1);
				let least = Self::replacing(sending.fee, weight);
				let fee = Self::fee_replacing(fee, least, weight)?;
				let total: u64 = spends
					.iter()
					.map(|(position, _)| self.outputs[position].amount)
					.sum();
				let back = total.checked_sub(fee).filter(|back| *back >= self.dust);
				let back = back.ok_or(Unable::Short(total))?;
				let current = self.give();
				let output = Output {
					key: self.keys[current as usize].hash,
					amount: back,
					memo: self.memo_of(current),
				};
				let signing = Signing {
					kind: Kind::Cancel,
					paid: 0,
					back,
					fee,
					slate: None,
					replacing: Some(id),
					claim: None,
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

	/// Gives out a key to be paid to, which is then held as paid to,
	/// so that nothing else is given it: the current key. Its number is
	/// given.
	fn give(&mut self) -> u32 {
		let key = self.current();
		self.keys[key as usize].paid = true;
		// (And the next is made: the last key is never one paid to.)
		self.current();
		key
	}

	/// A key of the wallet's that is held to be one of a policy's:
	/// its hash. It is kept as held before it is given.
	pub fn hold(&mut self) -> Result<Digest, Unable> {
		let key = self.give() as usize;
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
		let key = self.keys[named.key as usize].hash;
		blake3::hash(&[SALT_LABEL, &self.seed[..], named.name.bytes(), &key[..]].concat())
	}

	/// The record that the wallet's commitment to a name is of.
	fn record(&self, named: &Named) -> Record {
		Record {
			name: named.name,
			owner: self.keys[named.key as usize].hash,
			value: named.value,
			memo: with_memo(&self.memo_of(named.key), &[0; 32]),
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
	/// none said, for the wallet's address online ([`Wallet::online_id`]),
	/// so that what is paid to the name is paid to the wallet as what is
	/// paid to the address is, by a slate.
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
		let held = [self.give()];
		let value = value.unwrap_or_else(|| self.online_id());
		let named = Named {
			name,
			key: held[0],
			value,
			committed: None,
		};
		let operation = Op::Commit {
			commit: self.commitment(&named),
			memo: self.memo_of(held[0]),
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
	/// committed to in a block, not too long ago: and leaves `fee`. A
	/// commitment that the wallet found by its memo, and knows no name
	/// of, is the name's if it is of the name, the key that is to own
	/// it, and the salt of those, with the name standing for the
	/// wallet's address: one that was to stand for another is found
	/// when that is told with the name ([`Wallet::reveal_as`]), what
	/// it stands for being committed to with it.
	pub fn reveal(&mut self, name: &Name, fee: Fee) -> Result<Transaction, Unable> {
		self.reveal_as(name, None, fee)
	}

	/// The same, of a name that was committed to as standing for
	/// `value`, and not for the wallet's address: which a wallet made
	/// again from its phrase is to be told, to find the commitment
	/// again, as it is told the name. A wallet that knows the name
	/// knows what it was to stand for, and is told nothing by it.
	pub fn reveal_as(
		&mut self,
		name: &Name,
		value: Option<Digest>,
		fee: Fee,
	) -> Result<Transaction, Unable> {
		if !self.names.contains_key(name) {
			self.named_again(name, value);
		}
		let named = *self.names.get(name).ok_or(Unable::Unnamed)?;
		let (position, made) = named.committed.ok_or(Unable::Uncommitted)?;
		if !self.live(&named) {
			return Err(Unable::Late);
		}
		// (Revealed only once the commitment is as deep as what is spent
		// is to be: a block that is taken back would show the name, and
		// leave whoever saw it to take it first. And no sooner than a
		// name may be revealed after its commitment.)
		let deep = self.confirmations(made);
		if !self.ripe(made) {
			return Err(Unable::Young(self.waits(made)));
		}
		if deep < REVEAL_FROM {
			return Err(Unable::Soon(REVEAL_FROM - deep));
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

	/// Has the wallet have given the name under a name of the point
	/// `point`, as `given` says: in the place of what it gave of it
	/// before. Kept.
	pub fn give_name(&mut self, point: Digest, given: Given) -> Result<(), Unable> {
		let was = self.given.insert(point, given);
		if self.save().is_err() {
			match was {
				Some(was) => self.given.insert(point, was),
				None => self.given.remove(&point),
			};
			return Err(Unable::Unkept);
		}
		Ok(())
	}

	/// The names under names that the wallet gave, by their points.
	pub fn given_names(&self) -> &BTreeMap<Digest, Given> {
		&self.given
	}

	/// The wallet gives the name under a name of the point `point` no
	/// more: what it gave of it, if it gave it. Kept.
	pub fn stop_giving(&mut self, point: &Digest) -> Option<Given> {
		let was = self.given.remove(point)?;
		let _ = self.save();
		Some(was)
	}

	/// Has the wallet hold the certificate `cert` of the name under a name
	/// of the point `point`, of the number `seq`, that holds until
	/// `expires`: in the place of an earlier one of it, or as another,
	/// while it holds fewer than `most`. Whether it is held. Kept.
	pub fn hold_name(&mut self, point: Digest, held: Held, most: usize) -> bool {
		// (No more than so many under one name: so that whoever owns a
		// name, and gives names under it to a wallet that did not ask, does
		// not have it reached by those and by none that it wants.)
		let under = |held: &Held| held.cert.get(subname::UNDER).map(<[u8]>::to_vec);
		let of_name = |name: &Option<Vec<u8>>| {
			let same = self.held.values().filter(|was| under(was) == *name);
			name.is_some() && same.count() >= subname::EACH_NAME
		};
		let later = match self.held.get(&point) {
			Some(was) => was.seq < held.seq,
			None => self.held.len() < most && !of_name(&under(&held)),
		};
		if !later {
			return false;
		}
		self.held.insert(point, held);
		let _ = self.save();
		true
	}

	/// The certificates of names under names that the wallet holds, by
	/// their points.
	pub fn held_names(&self) -> &BTreeMap<Digest, Held> {
		&self.held
	}

	/// The wallet holds the name under a name of the point `point` no
	/// more: whether it held it. Kept.
	pub fn let_go_name(&mut self, point: &Digest) -> bool {
		let was = self.held.remove(point).is_some();
		if was {
			let _ = self.save();
		}
		was
	}

	/// Has a commitment that the wallet found, and knew no name of, be
	/// the commitment to `name`, if it is: to the name standing for
	/// `value`, or with none for the wallet's address.
	fn named_again(&mut self, name: &Name, value: Option<Digest>) {
		let value = value.unwrap_or_else(|| self.online_id());
		let found = self
			.unnamed
			.iter()
			.find_map(|(position, (made, key, commit))| {
				let named = Named {
					name: *name,
					key: *key,
					value,
					committed: Some((*position, *made)),
				};
				(self.commitment(&named) == *commit).then_some((*position, named))
			});
		if let Some((position, named)) = found {
			self.unnamed.remove(&position);
			self.names.insert(*name, named);
		}
	}

	/// A transaction that gives the name whose record is `now`, as
	/// the chain has it, another: and leaves `fee`. The owner that
	/// the name has is a key of the wallet's, which signs what the
	/// record is to become, with a one-time key that has not signed.
	///
	/// The name is put under `owner`, with its memo in the record
	/// ([`Wallet::owner_key`]), and stands for `value`. With no owner
	/// said, under a key of the wallet's that is held for it: with one,
	/// the name is given to whoever has that key. With no
	/// value said, a name given stands for what it stood for, until
	/// whoever it is given to says otherwise: and one kept, for the
	/// wallet's address online.
	pub fn update(
		&mut self,
		now: &Record,
		owner: Option<(Digest, [u8; MEMO])>,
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
		let (owner, memo) = owner.unwrap_or_else(|| {
			held.push(self.give());
			(self.keys[held[0] as usize].hash, self.memo_of(held[0]))
		});
		// What it stands for: what is said, or, as it is given, what it
		// stood for, and kept, the wallet's address.
		let value = match (value, held.is_empty()) {
			(Some(value), _) => value,
			(None, true) => now.value,
			(None, false) => self.online_id(),
		};
		// (Of the number after the record's: [`Record::serial`].)
		let serial = now.serial().checked_add(1).ok_or(Unable::Unpending)?;
		let record = Record {
			name: now.name,
			owner,
			value,
			memo: with_memo(&memo, &now.memo),
		}
		.with_serial(serial);
		// The one-time key is kept as used by the writing of the file
		// that keeps what the transaction spends as sent: and signs
		// with it ([`Wallet::sign`]). The transaction's id is of the
		// record, and not of the signature, which is put in when it is
		// made.
		self.keys[key as usize].used |= 1 << leaf;
		let public = self.keys[key as usize].public;
		let unsigned = Op::Update {
			record,
			was: now.hash(),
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

	/// Whether what is paid to the key `key` under `memo` is found again
	/// by a wallet made again from the seed: whether the memo is the one
	/// of that key, which is what such a wallet finds its outputs by.
	fn recoverable(&self, key: u32, memo: &[u8; MEMO]) -> bool {
		*memo == self.memo_of(key)
	}

	/// The memo of the wallet's key of the hash `hash`: what is paid to
	/// it is to have it, to be found again from the seed.
	pub fn memo_for(&self, hash: &Digest) -> Option<[u8; MEMO]> {
		self.key_of(hash).map(|key| self.memo_of(key))
	}

	/// Whether the output at `position` is an unspent one of the
	/// wallet's.
	pub fn owns(&self, position: u64) -> bool {
		self.outputs
			.get(&position)
			.is_some_and(|owned| owned.state == State::Unspent)
	}

	/// Whether the wallet's output at `position` would be found again by
	/// a wallet made again from its seed ([`Wallet::recoverable`]).
	pub fn is_recoverable(&self, position: u64) -> bool {
		(self.outputs.get(&position)).is_none_or(|owned| self.recoverable(owned.key, &owned.memo))
	}

	/// Sweeps the output at `position`, which was paid to a key of the
	/// wallet's under a memo that is not its own: pays it back to the
	/// wallet, to a key of its own under that key's memo, leaving `fee`.
	/// With it goes what else of that key is unspent and ripe, which the
	/// key signs once for all of: the largest first, as much as there is
	/// room for in a transaction that the nodes pass on ([`MOST_BYTES`]).
	/// What a wallet made again from its seed would not find, it then
	/// finds.
	pub fn sweep_output(&mut self, position: u64, fee: Fee) -> Result<Transaction, Unable> {
		let owned = *self
			.outputs
			.get(&position)
			.filter(|owned| owned.state == State::Unspent)
			.ok_or(Unable::NotOwned)?;
		if self.recoverable(owned.key, &owned.memo) {
			return Err(Unable::Recoverable);
		}
		if !self.ripe(owned.made) {
			return Err(Unable::Young(self.waits(owned.made)));
		}
		if !self.signs_to_spend(owned.key) {
			return Err(Unable::Worn);
		}
		let others: Vec<(u64, u64)> = (self.spendable().into_iter())
			.find(|(key, ..)| *key == owned.key)
			.map(|(_, _, outputs)| outputs)
			.unwrap_or_default()
			.into_iter()
			.filter(|(other, _)| *other != position)
			.collect();
		let plain = input_bytes(PLAIN);
		let room = MOST_BYTES.saturating_sub(bytes_beside(1, &[]));
		let room = room.saturating_sub(self.inputs_bytes(owned.key, 1, plain));
		let (mut of_key, ..) = self.fitting(owned.key, &others, room, plain);
		of_key.insert(0, position);
		let total: u64 = (of_key.iter())
			.map(|position| self.outputs[position].amount)
			.sum();
		let fee = fee.of(self.weights.of(of_key.len(), 1));
		let back = total.checked_sub(fee).filter(|back| *back >= self.dust);
		let back = back.ok_or(Unable::Short(total))?;
		let current = self.give();
		let output = Output {
			key: self.keys[current as usize].hash,
			amount: back,
			memo: self.memo_of(current),
		};
		let signing = Signing {
			back,
			fee,
			..Signing::of(Kind::Sweep, 0)
		};
		let spends = of_key
			.iter()
			.map(|position| (*position, owned.key))
			.collect();
		let made = self.signed(spends, vec![output], Vec::new(), signing);
		if made.is_err() {
			self.keys[current as usize].paid = false;
		}
		made
	}

	/// What the transaction of the id `id` spends of the wallet's is
	/// the wallet's to spend again: as when the pool did not take it.
	/// The one-time keys that signed it are used all the same. It is
	/// given up, and its other versions with it: but a block may have
	/// one all the same ([`Wallet::give_up`]).
	pub fn release(&mut self, id: &Digest) {
		for owned in self.outputs.values_mut() {
			if owned.state == State::Sent(*id) {
				owned.state = State::Unspent;
			}
		}
		if let Some(sending) = self.sending.remove(id) {
			self.staged(sending.row, Stage::Cancelled);
			self.give_up(*id, sending);
		}
		for (version, sending) in self.versions.remove(id).into_iter().flatten() {
			self.give_up(version, sending);
		}
	}

	/// The transaction `id`, which the wallet was sending as `sending`,
	/// is never to be in a block: what it spends was spent by another,
	/// which is none of its versions (a payment that the wallet gave up
	/// and that a miner had, of which it is another's version; or what
	/// the wallet knows nothing of). It is given up, and its versions
	/// with it, its row as one that was: and what else it spent is the
	/// wallet's to spend again, as it is sent no longer.
	fn spent_from_under(&mut self, id: Digest, sending: Sending) {
		for owned in self.outputs.values_mut() {
			if owned.state == State::Sent(id) {
				owned.state = State::Unspent;
			}
		}
		self.staged(sending.row, Stage::Cancelled);
		self.give_up(id, sending);
		for (version, sending) in self.versions.remove(&id).into_iter().flatten() {
			self.give_up(version, sending);
		}
	}

	/// The transaction `id`, which the wallet signed as `sending`, is
	/// given up: and kept a while, as a block may have it all the same
	/// ([`Wallet::given_up`]). The one given up longest ago goes, if
	/// there are more than are kept.
	fn give_up(&mut self, id: Digest, sending: Sending) {
		self.given_up.insert(id, (self.height, sending));
		while self.given_up.len() > GIVEN_UP_MOST {
			let oldest = (self.given_up.iter())
				.min_by_key(|(_, (at, _))| *at)
				.map(|(id, _)| *id)
				.expect("one given up");
			self.given_up.remove(&oldest);
		}
	}

	/// Each transaction that the wallet gave up that spends what one
	/// that it sends spends is a version of that one: of the two, only
	/// one can be in a block, and that may be the one given up, as one
	/// that a miner had before the other was signed. It is looked for
	/// in a block as the other versions are.
	fn given_up_as_versions(&mut self) {
		if self.given_up.is_empty() {
			return;
		}
		let ids: Vec<Digest> = self.given_up.keys().copied().collect();
		for id in ids {
			let (_, given_up) = &self.given_up[&id];
			let spends: Vec<u64> = given_up.transaction.spends().collect();
			let mut sent = self.sending.iter();
			let by = sent.find(|(_, sending)| {
				(sending.transaction.spends()).any(|position| spends.contains(&position))
			});
			if let Some(by) = by.map(|(by, _)| *by) {
				let (_, given_up) = self.given_up.remove(&id).expect("one given up");
				self.versions.entry(by).or_default().push((id, given_up));
			}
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
		put(ONE, b"network", self.network.to_vec());
		put(ONE, b"height", self.height.to_le_bytes().to_vec());
		put(ONE, b"restored", vec![u8::from(self.restored)]);
		put(ONE, b"dropped", self.dropped.to_le_bytes().to_vec());
		for (number, key) in self.keys.iter().enumerate() {
			put(KEYS, &(number as u32).to_be_bytes(), key_bytes(key));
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
		// Of a payment begun: its amount and fee, the secret of its tag,
		// and its note and name, each with its length before it.
		for (id, begun) in &self.begun {
			let mut value = [begun.amount.to_le_bytes(), begun.fee.to_le_bytes()].concat();
			value.extend(begun.secret);
			for short in [&begun.note, &begun.name] {
				value.push(short.len() as u8);
				value.extend(short);
			}
			put(BEGUN, id, value);
		}
		for (row, payment) in &self.payments {
			put(PAYMENTS, &row.to_be_bytes(), payment.to_bytes());
		}
		for (row, note) in &self.notes {
			put(NOTES, &row.to_be_bytes(), note.clone());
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
		// Of an invoice: the amount asked for, until when, and its row; and
		// the tag of its payer, once it is answered.
		for (number, invoiced) in &self.invoices {
			let mut value = [
				&invoiced.amount.to_le_bytes()[..],
				&invoiced.until.to_le_bytes()[..],
				&invoiced.row.to_le_bytes()[..],
			]
			.concat();
			value.extend(invoiced.payer.iter().flatten());
			put(INVOICES, number, value);
		}
		for (position, (made, key, commit)) in &self.unnamed {
			let value = [&made.to_le_bytes()[..], &key.to_le_bytes()[..], commit].concat();
			put(UNNAMED, &position.to_be_bytes(), value);
		}
		// What it gave: the label and the name, the holder, the number,
		// the time, and whether it was passed on. What it holds: the
		// number, the time and the certificate.
		for (point, given) in &self.given {
			let mut value = [&given.label.bytes()[..], given.name.bytes(), &given.holder].concat();
			value.extend(given.seq.to_le_bytes());
			value.extend(given.expires.to_le_bytes());
			value.push(u8::from(given.given));
			put(GIVEN, point, value);
		}
		for (point, held) in &self.held {
			let mut value = held.seq.to_le_bytes().to_vec();
			value.extend(held.expires.to_le_bytes());
			value.extend(&held.cert);
			put(HELD, point, value);
		}
		for (id, sending) in &self.sending {
			put(SENDING, id, sending_bytes(sending));
		}
		// Of what landed: the height of the block, and what was sent.
		for (id, (height, sending)) in &self.landed {
			let value = [&height.to_le_bytes()[..], &sending_bytes(sending)].concat();
			put(LANDED, id, value);
		}
		for (id, others) in &self.versions {
			for (version, sending) in others {
				put(
					VERSIONS,
					&[&id[..], version].concat(),
					sending_bytes(sending),
				);
			}
		}
		for (id, (height, sending)) in &self.given_up {
			let value = [&height.to_le_bytes()[..], &sending_bytes(sending)].concat();
			put(GIVEN_UP, id, value);
		}
		for row in self.rows.values() {
			let mut value = Vec::new();
			row_bytes(&mut value, row);
			put(ROWS, &row.number.to_be_bytes(), value);
			if row.invoice {
				put(PAID_INVOICES, &row.number.to_be_bytes(), Vec::new());
			}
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
		let network: Digest = one(b"network")?.as_slice().try_into().ok()?;
		let seed = match locked(&secret) {
			true => [0; 32],
			false => seed_of(&open_secret(&secret, "").ok()?, &network),
		};
		let mut wallet = Self::new_kept(seed, secret);
		wallet.network = network;
		wallet.height = number(one(b"height")?)?;
		// (None, of a file from before rows were let go of.)
		wallet.dropped = match one(b"dropped") {
			Some(dropped) => number(dropped)?,
			None => 0,
		};
		wallet.restored = match one(b"restored")?.as_slice() {
			[0] => false,
			[1] => true,
			_ => return None,
		};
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
			let [paid, found] = take(&mut left)?;
			let found = match found {
				0 => None,
				found if u32::from(found) <= HALF => Some(found - 1),
				_ => return None,
			};
			let nonce = take(&mut left)?;
			if key != (at as u32).to_be_bytes() || paid > 1 || !left.is_empty() {
				return None;
			}
			wallet.insert(Key {
				public,
				hash: public.hash(),
				used,
				paid: paid != 0,
				nonce,
				found,
			});
		}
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
			if key as usize >= wallet.keys.len() || !left.is_empty() {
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
			let secret = take(&mut left)?;
			let mut short = || {
				let length = take::<1>(&mut left)?[0];
				let (taken, rest) = left.split_at_checked(usize::from(length))?;
				left = rest;
				Some(taken.to_vec())
			};
			let (note, name) = (short()?, short()?);
			if !left.is_empty() {
				return None;
			}
			let begun = Begun {
				amount,
				fee,
				secret,
				note,
				name,
			};
			wallet.begun.insert(key.try_into().ok()?, begun);
		}
		for (row, value) in of(PAYMENTS) {
			let row = u32::from_be_bytes(row.try_into().ok()?);
			wallet.payments.insert(row, Payment::from_bytes(value)?);
		}
		for (row, value) in of(NOTES) {
			let row = u32::from_be_bytes(row.try_into().ok()?);
			wallet.notes.insert(row, value.to_vec());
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
			if key as usize >= wallet.keys.len() || !left.is_empty() {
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
			if key as usize >= wallet.keys.len() || !left.is_empty() {
				return None;
			}
			wallet.answered.insert(key, (amount, at));
		}
		for (number, value) in of(INVOICES) {
			let mut left = value;
			let amount = u64::from_le_bytes(take(&mut left)?);
			let until = u64::from_le_bytes(take(&mut left)?);
			let row = u32::from_le_bytes(take(&mut left)?);
			// (The payer's tag, once it is answered: else nothing.)
			let payer = match left.is_empty() {
				true => None,
				false => Some(take(&mut left)?),
			};
			if !left.is_empty() {
				return None;
			}
			let invoiced = Invoiced {
				amount,
				until,
				row,
				payer,
			};
			wallet.invoices.insert(number.try_into().ok()?, invoiced);
		}
		for (point, value) in of(GIVEN) {
			let point = point.try_into().ok()?;
			let mut left = value;
			let (label, name) = (take(&mut left)?, take(&mut left)?);
			let holder = take(&mut left)?;
			let seq = u64::from_le_bytes(take(&mut left)?);
			let expires = u64::from_le_bytes(take(&mut left)?);
			let [given] = take(&mut left)?;
			if given > 1 || !left.is_empty() {
				return None;
			}
			let given = Given {
				label: Name::from_bytes(&label)?,
				name: Name::from_bytes(&name)?,
				holder,
				seq,
				expires,
				given: given == 1,
			};
			wallet.given.insert(point, given);
		}
		for (point, value) in of(HELD) {
			let point = point.try_into().ok()?;
			let mut left = value;
			let seq = u64::from_le_bytes(take(&mut left)?);
			let expires = u64::from_le_bytes(take(&mut left)?);
			let cert = left.to_vec();
			wallet.held.insert(point, Held { seq, expires, cert });
		}
		for (position, value) in of(UNNAMED) {
			let position = u64::from_be_bytes(position.try_into().ok()?);
			let mut left = value;
			let made = u32::from_le_bytes(take(&mut left)?);
			let key = u32::from_le_bytes(take(&mut left)?);
			let commit = take(&mut left)?;
			if key as usize >= wallet.keys.len() || !left.is_empty() {
				return None;
			}
			wallet.unnamed.insert(position, (made, key, commit));
		}
		for (key, value) in of(SENDING) {
			wallet
				.sending
				.insert(key.try_into().ok()?, read_sending(value)?);
		}
		for (key, value) in of(LANDED) {
			let mut left = value;
			let height = u32::from_le_bytes(take(&mut left)?);
			let landed = (height, read_sending(left)?);
			wallet.landed.insert(key.try_into().ok()?, landed);
		}
		for (key, value) in of(GIVEN_UP) {
			let mut left = value;
			let height = u32::from_le_bytes(take(&mut left)?);
			let given_up = (height, read_sending(left)?);
			wallet.given_up.insert(key.try_into().ok()?, given_up);
		}
		for (key, value) in of(VERSIONS) {
			let (id, version) = key.split_at_checked(32)?;
			let (id, version): (Digest, Digest) = (id.try_into().ok()?, version.try_into().ok()?);
			let others = wallet.versions.entry(id).or_default();
			others.push((version, read_sending(value)?));
		}
		// (Each by its number, the first first: a row may have been let go
		// of, and no number is had twice.)
		for (key, value) in of(ROWS) {
			let mut left = value;
			let row = read_row(&mut left)?;
			let after = wallet
				.rows
				.keys()
				.next_back()
				.is_none_or(|last| row.number > *last);
			if key != row.number.to_be_bytes() || !after || row.number == 0 || !left.is_empty() {
				return None;
			}
			wallet.rows.insert(row.number, row);
		}
		// (A wallet kept before there were any has none.)
		for (key, value) in of(PAID_INVOICES) {
			let number = u32::from_be_bytes(key.try_into().ok()?);
			let row = wallet.rows.get_mut(&number)?;
			if !value.is_empty() || row.kind != Kind::Sent || row.slate.is_none() {
				return None;
			}
			row.invoice = true;
		}
		(!wallet.keys.is_empty()).then_some(wallet)
	}

	/// A wallet of `seed` and `secret` with nothing else: to be read
	/// into.
	fn new_kept(seed: [u8; 32], secret: Vec<u8>) -> Self {
		Self {
			seed,
			secret,
			network: [0; 32],
			restored: false,
			keys: Vec::new(),
			by_hash: HashMap::new(),
			nonces: HashMap::new(),
			unnamed: BTreeMap::new(),
			chance: chance(&seed),
			mining: VecDeque::new(),
			outputs: BTreeMap::new(),
			trail: VecDeque::new(),
			height: 0,
			begun: BTreeMap::new(),
			payments: BTreeMap::new(),
			notes: BTreeMap::new(),
			names: BTreeMap::new(),
			answered: BTreeMap::new(),
			invoices: BTreeMap::new(),
			given: BTreeMap::new(),
			held: BTreeMap::new(),
			sending: BTreeMap::new(),
			landed: BTreeMap::new(),
			again: Vec::new(),
			rows: BTreeMap::new(),
			dropped: 0,
			replaced: None,
			versions: HashMap::new(),
			given_up: BTreeMap::new(),
			settled: Vec::new(),
			kept: None,
			min_confirmations: 1,
			unpaid_most: DEFAULT_UNPAID_MOST,
			weights: Weights::DEFAULT,
			dust: DUST,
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
		wallet.kept = Some(Kept {
			store: Some(store),
			records,
			path: path.to_path_buf(),
		});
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
				store: Some(store),
				records: Records::new(),
				path: path.to_path_buf(),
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
		// A store let go of and not had again ([`Wallet::kept_anew`]) is
		// opened again: or the wallet is not kept, and says so.
		let store = match &mut kept.store {
			Some(store) => store,
			empty => empty.insert(Store::open(&kept.path)?),
		};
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
		let mut txn = store.begin();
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
	use crate::name::{Name, Op, REVEAL_FROM, REVEAL_UNTIL};
	use crate::payment::{Output, Transaction, commitment};
	use crate::phrase;
	use crate::pool::{DUST, REPLACEMENT_FEE_PER_UNIT};
	use crate::signature::PLAIN;
	use crate::slate::Slate;
	use crate::target::{Schedule, Target};
	use crate::testing::scratch;
	use crate::wallet::{
		ANSWERED_FOR, Ask, Balance, Fee, HALF, Held, Key, Kind, MEMO, MOST_BYTES, NONCE, ONE, ROWS,
		Settled, Signing, Stage, State, Unable, Wallet, memo_in, most_inputs,
	};
	use crate::work::Params;
	use std::fs;

	const BEGAN: u64 = 1_000_000;

	fn network() -> Network {
		let first = Target::of_zeros(3);
		Network {
			start: None,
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
	fn grow(chain: &mut Chain, to: &Digest, tag: u8, body: Vec<Transaction>) {
		grow_paid(chain, (*to, [tag; MEMO]), body);
	}

	/// The same, paid to `to` with its memo.
	fn grow_paid(chain: &mut Chain, to: (Digest, [u8; MEMO]), mut body: Vec<Transaction>) {
		let height = chain.height() + 1;
		let fees: u64 = body.iter().map(Transaction::fee).sum();
		body.push(Transaction {
			outputs: vec![Output {
				key: to.0,
				amount: subsidy(height) + fees,
				memo: to.1,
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

	/// The same, paid to the current key of `wallet` under its memo: as
	/// what a wallet is paid is.
	fn grow_own(chain: &mut Chain, wallet: &mut Wallet, body: Vec<Transaction>) {
		let to = wallet.address();
		let memo = wallet.memo_of(wallet.key_of(&to).unwrap());
		grow_paid(chain, (to, memo), body);
	}

	/// Has `wallet` have the keys that `other` has that it has not, each
	/// as it was made: as a wallet whose file had them.
	fn add_keys(wallet: &mut Wallet, other: &Wallet) {
		for key in &other.keys[wallet.keys.len()..] {
			wallet.insert(Key {
				used: 0,
				paid: false,
				..key.clone()
			});
		}
	}

	/// The same, with none of its own.
	fn same_keys(wallet: &mut Wallet, other: &Wallet) {
		wallet.keys.clear();
		wallet.by_hash.clear();
		wallet.nonces.clear();
		add_keys(wallet, other);
	}

	#[test]
	fn wallet_keys() {
		// A key to be paid to is made from the seed and a nonce drawn
		// for it: the same seed and nonce make the same key, and another
		// seed or nonce others. The current key is the first that the
		// wallet made and did not give out.
		let mut wallet = Wallet::new([1; 16]);
		assert_eq!(wallet.keys(), 1);
		let first = wallet.address();
		assert_eq!((wallet.address(), wallet.keys()), (first, 1));
		assert_eq!(wallet.secret(0).public().hash(), first);
		let nonce = wallet.keys[0].nonce;
		let mut same = Wallet::new([1; 16]);
		assert_ne!(same.address(), first);
		assert_eq!(same.secret_of(&nonce).public().hash(), first);
		let other = Wallet::new([2; 16]);
		assert_ne!(other.secret_of(&nonce).public().hash(), first);
		assert_eq!(wallet.secret(0).public().height, PLAIN);
		assert_eq!(wallet.balance(), Balance::default());
		assert_eq!(wallet.at(), None);
		// Given out, it is given out no more: the next is made.
		assert_eq!((wallet.give(), wallet.keys()), (0, 2));
		assert_ne!(wallet.address(), first);
		// Its memo: its nonce, and a tag that only the seed makes.
		let memo = wallet.memo(&nonce);
		assert_eq!((&memo[..NONCE], wallet.memo_of(0)), (&nonce[..], memo));
		assert_eq!(wallet.nonce_in(&memo), Some(nonce));
		assert_eq!(other.nonce_in(&memo), None);
		let mut wrong = memo;
		wrong[NONCE] ^= 1;
		assert_eq!(wallet.nonce_in(&wrong), None);
		// The one-time keys that sign: of a key that the wallet made,
		// the lowest of the first half; of one that it found again, of
		// the second, from the one it drew, round.
		assert_eq!(Wallet::leaf_of(0, None), Some(0));
		assert_eq!(Wallet::leaf_of(0b1011, None), Some(2));
		assert_eq!(Wallet::leaf_of(0x7f, None), Some(HALF - 1));
		assert_eq!(Wallet::leaf_of(0xff, None), None);
		assert_eq!(Wallet::leaf_of(0xff00, None), Some(0));
		assert_eq!(Wallet::leaf_of(0, Some(0)), Some(HALF));
		assert_eq!(Wallet::leaf_of(0, Some(5)), Some(13));
		assert_eq!(Wallet::leaf_of(0xe000, Some(5)), Some(HALF));
		assert_eq!(Wallet::leaf_of(0xff00, Some(3)), None);
		assert_eq!(Wallet::leaf_of(0xff, Some(3)), Some(11));
	}

	#[test]
	fn wallet_follows() {
		// The wallet goes through the chain's blocks: what is paid to
		// its keys is its own, at the position that the block gave
		// it, and each key is paid to once where the wallet chooses.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([1; 16]);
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
			grow_own(&mut chain, &mut wallet, Vec::new());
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
			grow_own(&mut chain, &mut wallet, Vec::new());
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
		let mut wallet = Wallet::new([1; 16]);
		wallet.follow(&chain);
		for _ in 0..3 {
			grow_own(&mut chain, &mut wallet, Vec::new());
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
		let mut wallet = Wallet::new([2; 16]);
		wallet.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut wallet, Vec::new());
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
		let mut more = Wallet::new([3; 16]);
		more.follow(&chain);
		grow_own(&mut chain, &mut more, Vec::new());
		more.follow(&chain);
		let slate = more.begin(5 * COIN, Fee::PerUnit(rate), b"", b"").unwrap();
		assert_eq!(slate.fee, rate * 7);
		assert_eq!(more.rows()[0].stage, Stage::Begun);
	}

	#[test]
	fn wallet_last_replacement() {
		// What the wallet sends is signed with the first one-time key of
		// what it spends, and each that takes its place with the next:
		// the eighth is the last, and is said to be, and nothing takes
		// the place of that one.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([4; 16]);
		wallet.follow(&chain);
		grow_own(&mut chain, &mut wallet, Vec::new());
		wallet.follow(&chain);
		let sent = wallet.pay(&[9; 32], COIN, Fee::PerUnit(30_000)).unwrap();
		assert!(!wallet.last_signed(&sent));
		let mut row = 1;
		for leaf in 1..HALF {
			let bumped = wallet.bump(row, None).unwrap();
			assert_eq!(bumped.inputs[0].signature.leaf, leaf);
			assert_eq!(wallet.last_signed(&bumped), leaf == HALF - 1, "{}", leaf);
			row = wallet.rows.len() as u32;
		}
		assert_eq!(wallet.bump(row, None).err(), Some(Unable::Worn));
		assert_eq!(wallet.cancel(row, None).err(), Some(Unable::Worn));
	}

	#[test]
	fn wallet_replaced_lands() {
		// A payment that was sped up, and then taken back: and a miner
		// that had the first puts that in a block. It is the first that
		// is confirmed, and what took its place that is not.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([4; 16]);
		wallet.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut wallet, Vec::new());
			wallet.follow(&chain);
		}
		let first = wallet.pay(&[9; 32], COIN, Fee::PerUnit(30_000)).unwrap();
		wallet.bump(1, None).unwrap();
		wallet.cancel(2, None).unwrap().unwrap();
		let _ = wallet.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		wallet.follow(&chain);
		let settled = wallet.take_settled();
		assert!(matches!(settled[..], [Settled::Sent(id, _, 3)] if id == first.id()));
		let stages: Vec<Stage> = wallet.rows().iter().map(|row| row.stage).collect();
		assert_eq!(
			stages,
			[Stage::Confirmed(3), Stage::Replaced(3), Stage::Cancelled]
		);
		assert!(wallet.unconfirmed().is_empty());
	}

	#[test]
	fn wallet_replaced_lands_after_restart() {
		// A payment taken back, and the wallet read again from its store
		// before either is in a block: and a miner that had the first
		// puts that in one. It is still the first that is confirmed, and
		// what took its place that is not.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([4; 16]);
		wallet.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut wallet, Vec::new());
			wallet.follow(&chain);
		}
		let first = wallet.pay(&[9; 32], COIN, Fee::PerUnit(30_000)).unwrap();
		let back = wallet.cancel(1, None).unwrap().unwrap();
		let _ = wallet.take_settled();
		let mut wallet = Wallet::from_records(&wallet.records()).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		wallet.follow(&chain);
		let settled = wallet.take_settled();
		assert!(
			matches!(settled[..], [Settled::Sent(id, _, 3)] if id == first.id()),
			"the first landed, but the wallet says {:?} did (the first is {:?}, its taking back {:?})",
			settled,
			first.id(),
			back.id()
		);
		let stages: Vec<Stage> = wallet.rows().iter().map(|row| row.stage).collect();
		assert_eq!(stages, [Stage::Confirmed(3), Stage::Cancelled]);
	}

	#[test]
	fn wallet_replaced_middle_lands_after_restart() {
		// A payment sped up, and then taken back, and the wallet read
		// again from its store: and a miner that had the one sped up
		// puts that in a block. It is that one, the middle of the three,
		// that is confirmed: not the first, nor the last.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([4; 16]);
		wallet.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut wallet, Vec::new());
			wallet.follow(&chain);
		}
		wallet.pay(&[9; 32], COIN, Fee::PerUnit(30_000)).unwrap();
		let bumped = wallet.bump(1, None).unwrap();
		let back = wallet.cancel(2, None).unwrap().unwrap();
		let _ = wallet.take_settled();
		let mut wallet = Wallet::from_records(&wallet.records()).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![bumped.clone()]);
		wallet.follow(&chain);
		let settled = wallet.take_settled();
		assert!(
			matches!(settled[..], [Settled::Sent(id, _, 3)] if id == bumped.id()),
			"the one sped up landed, but the wallet says {:?} did (that one is {:?}, its taking back {:?})",
			settled,
			bumped.id(),
			back.id()
		);
		let stages: Vec<Stage> = wallet.rows().iter().map(|row| row.stage).collect();
		assert_eq!(stages[1..], [Stage::Confirmed(3), Stage::Cancelled]);
	}

	#[test]
	fn wallet_replaced_scan_finds_the_first() {
		// A payment taken back, before either is in a block: and a miner
		// that had the first puts that in one, which the wallet comes to
		// by reading the chain all again, not block by block. It is the
		// first that is confirmed, at the height of that block, and not
		// what took its place, as being in some block or other.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([4; 16]);
		wallet.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut wallet, Vec::new());
			wallet.follow(&chain);
		}
		let first = wallet.pay(&[9; 32], COIN, Fee::PerUnit(30_000)).unwrap();
		let back = wallet.cancel(1, None).unwrap().unwrap();
		let _ = wallet.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		wallet.scan(&chain);
		let settled: Vec<Settled> = (wallet.take_settled().into_iter())
			.filter(|settled| matches!(settled, Settled::Sent(..) | Settled::SentBy(..)))
			.collect();
		assert!(
			matches!(settled[..], [Settled::Sent(id, _, 3)] if id == first.id()),
			"the first landed, but the scan says {:?} (the first is {:?}, its taking back {:?})",
			settled,
			first.id(),
			back.id()
		);
		let stages: Vec<Stage> = wallet.rows().iter().map(|row| row.stage).collect();
		assert_eq!(stages, [Stage::Confirmed(3), Stage::Cancelled]);
	}

	#[test]
	fn wallet_replacement_taken_back_then_first_lands() {
		// A payment taken back, and the taking back put in a block: and
		// then the chain goes over to a branch whose block of the same
		// height has the first instead. The wallet, taking back the one
		// block and going through the other, says that the first landed,
		// and not the taking back, which no block of this chain has.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([4; 16]);
		wallet.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut wallet, Vec::new());
			wallet.follow(&chain);
		}
		let mut other = branch(&chain, 2);
		let first = wallet.pay(&[9; 32], COIN, Fee::PerUnit(30_000)).unwrap();
		let back = wallet.cancel(1, None).unwrap().unwrap();
		grow(&mut chain, &[8; 32], 0, vec![back.clone()]);
		wallet.follow(&chain);
		let _ = wallet.take_settled();
		assert_eq!(wallet.rows()[1].stage, Stage::Confirmed(3));
		grow(&mut other, &[8; 32], 1, vec![first.clone()]);
		grow(&mut other, &[8; 32], 2, Vec::new());
		assert!(wallet.follow(&other));
		let settled: Vec<Settled> = (wallet.take_settled().into_iter())
			.filter(|settled| matches!(settled, Settled::Sent(..) | Settled::SentBy(..)))
			.collect();
		assert!(
			matches!(settled[..], [Settled::Sent(id, _, 3)] if id == first.id()),
			"the first landed on this branch, but the wallet says {:?} did (the first is {:?}, its taking back {:?})",
			settled,
			first.id(),
			back.id()
		);
		assert_eq!(wallet.rows()[0].stage, Stage::Confirmed(3));
		assert_ne!(wallet.rows()[1].stage, Stage::Confirmed(3));
	}

	#[test]
	fn wallet_first_taken_back_then_replacement_lands() {
		// The other way about: a payment taken back, and a miner that
		// had the first puts that in a block; and then the chain goes
		// over to a branch whose block of the same height has the taking
		// back instead. It is the taking back that landed, and the coins
		// came back: the first is in no block of this chain.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([4; 16]);
		wallet.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut wallet, Vec::new());
			wallet.follow(&chain);
		}
		let mut other = branch(&chain, 2);
		let first = wallet.pay(&[9; 32], COIN, Fee::PerUnit(30_000)).unwrap();
		let back = wallet.cancel(1, None).unwrap().unwrap();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		wallet.follow(&chain);
		let _ = wallet.take_settled();
		assert_eq!(wallet.rows()[0].stage, Stage::Confirmed(3));
		grow(&mut other, &[8; 32], 1, vec![back.clone()]);
		grow(&mut other, &[8; 32], 2, Vec::new());
		assert!(wallet.follow(&other));
		let settled: Vec<Settled> = (wallet.take_settled().into_iter())
			.filter(|settled| matches!(settled, Settled::Sent(..) | Settled::SentBy(..)))
			.collect();
		assert!(
			matches!(settled[..], [Settled::Sent(id, _, 3)] if id == back.id()),
			"the taking back landed on this branch, but the wallet says {:?} did (the first is {:?}, its taking back {:?})",
			settled,
			first.id(),
			back.id()
		);
		assert_eq!(wallet.rows()[1].stage, Stage::Confirmed(3));
		assert_ne!(wallet.rows()[0].stage, Stage::Confirmed(3));
	}

	#[test]
	fn wallet_replaces() {
		// A payment in no block yet: sped up, from its change; taken back,
		// all of it to the wallet; and given up, if the node does not take
		// what was to take its place. Each a row, with a number that stays.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([4; 16]);
		wallet.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut wallet, Vec::new());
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
		let slate = wallet.begin(COIN, Fee::Total(1000), b"", b"").unwrap();
		let number = wallet.rows().len() as u32;
		assert_eq!(wallet.cancel(number, None), Ok(None));
		assert_eq!(
			(wallet.begun(), wallet.rows()[number as usize - 1].stage),
			(0, Stage::Cancelled)
		);
		let mut other = Wallet::new([5; 16]);
		let answer = other.answer(&slate, &|_: &Name| None, 0).unwrap();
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
		let mut wallet = Wallet::new([1; 16]);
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
		// What the first block paid is the wallet's still, and nothing
		// else: spent by the payment that the lost block had, which is
		// sent again, as the node pools it again. It is not the wallet's
		// to spend twice.
		let owned: Vec<_> = wallet.outputs().collect();
		assert_eq!(owned.len(), 1);
		assert_eq!(
			(owned[0].0, owned[0].1.state),
			(0, State::Sent(payment.id()))
		);
		let balance = wallet.balance();
		assert_eq!((balance.spendable, balance.locked), (0, subsidy(1)));
		assert_eq!(wallet.rows().last().unwrap().stage, Stage::Sent);
		assert_eq!(wallet.sent(), [payment.id()]);
		// And it is to be given to the node again, once: nobody else has
		// it whole.
		assert_eq!(wallet.take_again(), std::slice::from_ref(&payment));
		assert!(wallet.take_again().is_empty());
		// The key that the lost block paid was paid to, all the same:
		// it is not the current one again.
		assert!(wallet.address() != first && wallet.address() != second);
	}

	#[test]
	fn wallet_branches_lost() {
		// The wallet sends what two blocks paid it, and no block has
		// the payment yet: and the chain goes over to a branch that has
		// the first of the two blocks, and not the second. No block
		// takes the payment now, half of what it spends being nowhere:
		// it is given up, and told of, and the other half is the
		// wallet's to spend again. It is not held for a payment that
		// never comes to a block.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([1; 16]);
		wallet.follow(&chain);
		grow_own(&mut chain, &mut wallet, Vec::new());
		let other = branch(&chain, 1);
		grow_own(&mut chain, &mut wallet, Vec::new());
		wallet.follow(&chain);
		let payment = wallet.pay(&[9; 32], subsidy(1) + 5, Fee::Total(0)).unwrap();
		assert_eq!(payment.inputs.len(), 2);
		assert_eq!(wallet.balance().locked, subsidy(1) + subsidy(2));
		let _ = wallet.take_settled();
		let mut other = other;
		for tag in 1..=2 {
			grow(&mut other, &[8; 32], tag, Vec::new());
		}
		assert!(wallet.follow(&other));
		assert_eq!(wallet.at(), Some((3, other.best())));
		let owned: Vec<_> = wallet.outputs().collect();
		assert_eq!(owned.len(), 1);
		assert_eq!((owned[0].0, owned[0].1.state), (0, State::Unspent));
		let balance = wallet.balance();
		assert_eq!((balance.spendable, balance.locked), (subsidy(1), 0));
		assert!(wallet.unconfirmed().is_empty() && wallet.take_again().is_empty());
		assert_eq!(wallet.rows().last().unwrap().stage, Stage::Cancelled);
		let given_up = Settled::GivenUp(payment.id(), subsidy(1) + 5, 2);
		assert_eq!(wallet.take_settled(), [given_up]);
		// And it is spent again, by a payment that a block takes.
		let again = wallet.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		assert!(fits(&other, std::slice::from_ref(&again)));
		// One that spends nothing of a block that was taken back waits
		// still, as it did (`wallet_branches`).
	}

	#[test]
	fn wallet_branches_same() {
		// The wallet sends what two blocks paid it, and the chain goes
		// over to a branch whose second block pays it the same, at the
		// same place, as a block of the same transactions does: the
		// payment holds still, and is sent still, and lands as any does.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([1; 16]);
		wallet.follow(&chain);
		grow_own(&mut chain, &mut wallet, Vec::new());
		wallet.follow(&chain);
		let to = wallet.address();
		let memo = wallet.memo_of(wallet.key_of(&to).unwrap());
		// (Two outputs: the wallet's, the same in both, and another's.)
		let paying = |chain: &mut Chain, tag: u8, body: Vec<Transaction>| {
			let height = chain.height() + 1;
			let fees: u64 = body.iter().map(Transaction::fee).sum();
			let mut body = body;
			body.push(Transaction {
				outputs: vec![
					Output {
						key: to,
						amount: subsidy(height) - 1,
						memo,
					},
					Output {
						key: [8; 32],
						amount: 1 + fees,
						memo: [tag; MEMO],
					},
				],
				..Transaction::default()
			});
			let time = BEGAN + 600 * u64::from(height);
			let mut block = chain.build(body, time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain.take_header(&block.header, time).unwrap();
			chain.take_body(&id, block.body).unwrap();
			chain.changes();
		};
		let mut other = branch(&chain, 1);
		paying(&mut chain, 1, Vec::new());
		wallet.follow(&chain);
		let payment = wallet.pay(&[9; 32], subsidy(1) + 5, Fee::Total(0)).unwrap();
		assert_eq!(payment.inputs.len(), 2);
		let _ = wallet.take_settled();
		paying(&mut other, 2, Vec::new());
		grow(&mut other, &[8; 32], 3, Vec::new());
		assert!(wallet.follow(&other));
		assert_eq!(wallet.at(), Some((3, other.best())));
		assert!(wallet.take_settled().is_empty());
		assert_eq!(wallet.sent(), [payment.id()]);
		assert_eq!(wallet.rows().last().unwrap().stage, Stage::Sent);
		let sent = State::Sent(payment.id());
		assert!(wallet.outputs().all(|(_, owned)| owned.state == sent));
		assert_eq!(wallet.balance().spendable, 0);
		// And it lands.
		grow(&mut other, &[8; 32], 4, vec![payment.clone()]);
		wallet.follow(&other);
		let settled = wallet.take_settled();
		assert!(matches!(settled[..], [Settled::Sent(id, _, 4)] if id == payment.id()));
		assert_eq!(wallet.rows().last().unwrap().stage, Stage::Confirmed(4));
	}

	#[test]
	fn wallet_scan_tells() {
		// Reading all that the chain has tells of what is other than
		// the wallet had it: an output of its own that it did not have,
		// and one that it had and the chain has not. With nothing other,
		// it tells of nothing.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([1; 16]);
		wallet.follow(&chain);
		for _ in 0..3 {
			grow_own(&mut chain, &mut wallet, Vec::new());
			wallet.follow(&chain);
		}
		let _ = wallet.take_settled();
		assert_eq!(wallet.scan(&chain), 3);
		assert!(wallet.take_settled().is_empty());
		// One that it has not, and one that is not there.
		let lost = wallet.outputs.remove(&1).unwrap();
		let none = super::Owned { amount: 7, ..lost };
		wallet.outputs.insert(99, none);
		assert_eq!(wallet.scan(&chain), 3);
		let told = [
			Settled::Found(1, subsidy(2), 2),
			Settled::Gone(99, 7),
			Settled::Scanned(1, 1),
		];
		assert_eq!(wallet.take_settled(), told);
		assert_eq!(unspent(&wallet).len(), 3);
		// A wallet made again finds all that it has: which is counted,
		// and not each a line beyond the first few.
		let mut again = Wallet::new([1; 16]);
		same_keys(&mut again, &wallet);
		again.scan(&chain);
		assert_eq!(again.take_settled().last(), Some(&Settled::Scanned(3, 0)));
	}

	#[test]
	fn wallet_scans() {
		// Where the blocks are not had, the wallet reads every output
		// of the chain: and has what is unspent of its own.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([1; 16]);
		wallet.follow(&chain);
		for _ in 0..3 {
			grow_own(&mut chain, &mut wallet, Vec::new());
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
		let mut scanned = Wallet::new([1; 16]);
		same_keys(&mut scanned, &wallet);
		assert_eq!(scanned.scan(&chain), 3);
		assert_eq!((unspent(&scanned), scanned.balance()), (followed, balance));
		assert_eq!(scanned.at(), Some((4, chain.best())));
		// (It does not know that a key whose output is spent was ever
		// paid to: that is kept with the keys, and is not to be found
		// on the chain. A wallet that scans has its keys as they were
		// kept, with that.)
		assert_ne!(scanned.address(), wallet.address());
		// A wallet of another seed finds nothing: and one that has
		// not the keys that were paid finds what was paid with a memo of
		// the seed's, which is all of it here.
		assert_eq!(Wallet::new([2; 16]).scan(&chain), 0);
		assert_eq!(Wallet::new([1; 16]).scan(&chain), 3);
		// Following, from a block that the chain has not: it is
		// taken back, with those before it, as far as the wallet
		// remembers, and then every output is read.
		let mut lost = Wallet::new([1; 16]);
		same_keys(&mut lost, &wallet);
		lost.trail.push_back([5; 32]);
		lost.height = 2;
		assert!(lost.follow(&chain));
		assert_eq!((unspent(&lost), lost.at()), (unspent(&wallet), wallet.at()));
		// What is paid with a memo of the seed's is found by a wallet
		// of the seed that has none of the keys: found again, as a key
		// that it did not make.
		let mined = Wallet::new([1; 16]).mined_to();
		grow_paid(&mut chain, mined, Vec::new());
		let mut found = Wallet::new([1; 16]);
		assert_eq!(found.scan(&chain), 4);
		let key = &found.keys[found.key_of(&mined.0).unwrap() as usize];
		assert!(key.found.is_some());
		assert_eq!(Wallet::new([2; 16]).scan(&chain), 0);
	}

	#[test]
	fn wallet_fuzz() {
		// A wallet as its file has it, and a great many things that are
		// nearly that, as a file that is damaged is: a thing of it cut
		// short, made longer, a bit of it turned, or not there. Nothing
		// that is read brings the node to a stop: it is a wallet, or it
		// is none.
		let mut wallet = Wallet::new([1; 16]);
		for _ in 0..3 {
			wallet.mined_to();
		}
		wallet.begin(5, Fee::Total(1), b"a note", b"@shop").ok();
		let records = wallet.records();
		assert!(Wallet::from_records(&records).is_some());
		let keys: Vec<_> = records.keys().cloned().collect();
		let (tries, seed) = crate::testing::fuzz_params(4_000, 0x3a11e7);
		let mut chance = crate::testing::Tries(seed);
		let quiet = crate::testing::Quiet::new();
		let mut stopped = Vec::new();
		for n in 0..tries {
			let mut damaged = records.clone();
			let key = &keys[chance.under(keys.len())];
			let value = damaged.get_mut(key).unwrap();
			let at = chance.under(value.len());
			match chance.under(5) {
				0 => value.truncate(at),
				1 => value.push(chance.next() as u8),
				2 if !value.is_empty() => value[at] ^= 1 << chance.under(8),
				3 if !value.is_empty() => value[at] = chance.next() as u8,
				_ => drop(damaged.remove(key)),
			}
			let read = std::panic::catch_unwind(|| {
				if let Some(mut wallet) = Wallet::from_records(&damaged) {
					let _ = (wallet.balance(), wallet.records().len(), wallet.address());
				}
			});
			if read.is_err() {
				stopped.push(format!("try {} of {:?}", n, key));
			}
		}
		drop(quiet);
		assert!(stopped.is_empty(), "seed {}: {:?}", seed, stopped);
	}

	/// What `wallet` has that no block has spent, by where each is and
	/// how much it is.
	fn unspent(wallet: &Wallet) -> Vec<(u64, u64)> {
		let unspent = |(_, owned): &(u64, &super::Owned)| !matches!(owned.state, State::Spent(_));
		let held = wallet.outputs().filter(unspent);
		held.map(|(position, owned)| (position, owned.amount))
			.collect()
	}

	/// Whether a block after the last of `chain` may have `body`, with
	/// a transaction after it that takes what the block is given.
	fn fits(chain: &Chain, body: &[Transaction]) -> bool {
		let height = chain.height() + 1;
		let fees: u64 = body.iter().map(Transaction::fee).sum();
		let mut body = body.to_vec();
		body.push(Transaction {
			outputs: vec![Output {
				key: [8; 32],
				amount: subsidy(height) + fees,
				memo: [0; MEMO],
			}],
			..Transaction::default()
		});
		let time = BEGAN + 600 * u64::from(height);
		chain.build(body, time, [0; 32]).is_ok()
	}

	/// A chain that has the first `blocks` blocks of `chain`, and no
	/// more: to go on from there another way.
	fn branch(chain: &Chain, blocks: u32) -> Chain {
		let mut branch = Chain::new(network());
		for height in 1..=blocks {
			let id = chain.at(height).unwrap();
			let header = *chain.header(&id).unwrap();
			let time = BEGAN + 600 * u64::from(height);
			branch.take_header(&header, time).unwrap();
			branch.take_body(&id, chain.body(&id).unwrap()).unwrap();
		}
		branch.changes();
		branch
	}

	#[test]
	fn wallet_sequences_fuzz() {
		// A wallet through a great many turns of events, in an order of
		// no pattern: blocks that pay it and blocks that do not, with
		// its own payments in them or left out; payments that it makes;
		// the chain going over to another branch, which leaves the
		// first at any block, with some of the wallet's payments in it
		// and some not; and the wallet written, let go, and read again.
		//
		// Whatever the order, after every block that it goes through
		// the wallet is where the chain is, and has what a wallet made
		// again from its phrase finds on that chain, which never went
		// through the blocks that were taken back: no more and no less.
		// What it counts comes to what it holds. No two of its payments
		// that wait spend the one output. And a payment that it makes
		// is one that the chain it follows takes.
		let (tries, seed) = crate::testing::fuzz_params(4, 0x3a11e7);
		let dir = scratch("wallet_sequences_fuzz");
		for n in 0..tries {
			let mut chance = crate::testing::Tries(seed.wrapping_mul(0x9e37).wrapping_add(n) | 1);
			let _ = fs::remove_dir_all(&dir);
			fs::create_dir_all(&dir).unwrap();
			let path = dir.join("wallet");
			let entropy = [n as u8 ^ 0x5a; 16];
			let mut wallet = Wallet::of_phrase(&entropy, "").unwrap();
			wallet.keep_in(&path).unwrap();
			let mut chains = vec![Chain::new(network())];
			// The chain that the wallet follows, and the payments that
			// wait for a block.
			let mut on = 0;
			let mut waiting: Vec<Transaction> = Vec::new();
			let mut done = Vec::new();
			wallet.follow(&chains[on]);
			for _ in 0..(30 + chance.under(50)) {
				let what = chance.under(12);
				done.push(what);
				let said =
					|what: &str| format!("seed {} try {}: {}: after {:?}", seed, n, what, done);
				match what {
					// A block, on any of the branches: paying the wallet
					// or another, with what waits and holds there, or
					// with none of it.
					0..=4 => {
						let at = chance.under(chains.len());
						let chain = &mut chains[at];
						let mut body: Vec<Transaction> = Vec::new();
						for payment in &waiting {
							let with: Vec<_> = body.iter().chain([payment]).cloned().collect();
							if chance.under(4) > 0 && fits(chain, &with) {
								body = with;
							}
						}
						let to = match chance.under(3) {
							0 => ([8; 32], [chance.next() as u8; MEMO]),
							_ => wallet.mined_to(),
						};
						grow_paid(chain, to, body);
					}
					// Another branch, from any block of any of them: in
					// the place of one that the wallet does not follow,
					// when there are three.
					5 => {
						let of = chance.under(chains.len());
						let blocks = chance.under(chains[of].height() as usize + 1) as u32;
						let made = branch(&chains[of], blocks);
						match (chains.len() < 3, (on + 1) % 3) {
							(true, _) => chains.push(made),
							(false, other) => chains[other] = made,
						}
					}
					// A payment: of some of what can be spent, or of more
					// than there is.
					6..=8 => {
						let spendable = wallet.balance().spendable;
						let amount = 1 + chance.next() % (spendable + spendable / 8 + 1);
						let fee = Fee::Total(chance.next() % 3);
						if let Ok(payment) = wallet.pay(&[9; 32], amount, fee) {
							let chain = &chains[on];
							let synced = wallet.at().map(|at| at.1) == Some(chain.best());
							let takes = fits(chain, std::slice::from_ref(&payment));
							assert!(
								!synced || takes,
								"{}",
								said("a payment that no block takes")
							);
							waiting.push(payment);
						}
					}
					// Written, let go, and read again.
					9 => {
						wallet.save().unwrap();
						let (records, balance) = (wallet.records(), wallet.balance());
						drop(wallet);
						wallet = Wallet::open(&path).unwrap();
						assert!(wallet.records() == records, "{}", said("read as another"));
						assert_eq!(wallet.balance(), balance, "{}", said("read as another"));
					}
					// The wallet goes through what its chain has: or the
					// chain goes over to a branch that is longer.
					_ => {
						let longer = (0..chains.len()).max_by_key(|at| chains[*at].height());
						if let Some(longer) = longer.filter(|_| chance.under(2) == 0)
							&& chains[longer].height() > chains[on].height()
						{
							on = longer;
						}
						let chain = &chains[on];
						wallet.follow(chain);
						waiting.extend(wallet.take_again());
						let _ = wallet.take_settled();
						if chain.height() > 0 {
							let at = Some((chain.height(), chain.best()));
							assert_eq!(wallet.at(), at, "{}", said("not where the chain is"));
						}
						// What it sent and no block has yet is what a
						// block may have still: nothing of what it holds
						// is kept from it by a payment that none takes,
						// what that spent having gone with a block.
						for payment in wallet.unconfirmed() {
							let fits = fits(chain, std::slice::from_ref(&payment));
							assert!(fits, "{}", said("a payment waits that no block takes"));
						}
						// What it holds is what a wallet of its phrase
						// that never saw another branch finds.
						let mut again = Wallet::made_again(&entropy, &[0; 32], "").unwrap();
						again.follow(chain);
						let (has, found) = (unspent(&wallet), unspent(&again));
						assert_eq!(has, found, "{}", said("not what the chain has of it"));
					}
				}
				// What it counts is what it holds.
				let sum = |state: fn(&State) -> bool| -> u64 {
					let of = wallet.outputs().filter(|(_, owned)| state(&owned.state));
					of.map(|(_, owned)| owned.amount).sum()
				};
				let balance = wallet.balance();
				let counted = balance.spendable + balance.young + balance.unrecoverable;
				let unspent = sum(|state| *state == State::Unspent);
				assert_eq!(counted, unspent, "{}: {:?}", said("counted"), balance);
				let sent = sum(|state| matches!(state, State::Sent(_)));
				assert_eq!(balance.locked, sent, "{}: {:?}", said("locked"), balance);
				// And no output is spent by two of its payments that wait.
				// (An output is known by where it is and what it is: on
				// another branch, another may be in its place.)
				let mut spent: Vec<(u64, Digest)> = (wallet.unconfirmed().iter())
					.flat_map(|payment| payment.inputs.iter())
					.map(|input| (input.position, input.commitment()))
					.collect();
				spent.sort_unstable();
				let all = spent.len();
				spent.dedup();
				assert_eq!(spent.len(), all, "{}", said("an output spent twice"));
			}
			drop(wallet);
		}
		let _ = fs::remove_dir_all(&dir);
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
			grow_own(&mut chain, &mut wallet, Vec::new());
			wallet.follow(&chain);
		}
		// A payment keeps the one-time key as used, and what it
		// spends as sent, before it is signed: the store has both.
		let payment = wallet.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		// And a burn, which is a payment to be proven, with what it is
		// for: kept in the store too.
		let beneficiary = crate::proofs::Beneficiary::Address([3; 32]);
		let burned = wallet.burn(7, "kept", beneficiary, Fee::Total(0)).unwrap();
		let burn_row = wallet.rows().last().unwrap().number;
		let payments = wallet.payments().clone();
		let (keys, at) = (wallet.keys.clone(), wallet.at());
		drop(wallet);
		let mut wallet = Wallet::open(&path).unwrap();
		assert_eq!(wallet.keys, keys);
		assert_eq!(wallet.keys.iter().filter(|key| key.used == 1).count(), 2);
		let sent = wallet
			.outputs()
			.filter(|(_, owned)| owned.state == State::Sent(payment.id()));
		assert_eq!(sent.count(), 1);
		assert_eq!(wallet.payments(), &payments);
		assert_eq!(wallet.note(burn_row), Some(&b"kept"[..]));
		// And where it had come to, with the rest.
		assert_eq!(wallet.at(), at);
		grow(&mut chain, &[8; 32], 0, vec![payment, burned]);
		wallet.follow(&chain);
		wallet.save().unwrap();
		assert!(wallet.payments()[&burn_row].proven);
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
		let mut again = Wallet::new([5; 16]);
		let there = again.keep_in(&path).err().map(|err| err.code());
		assert_eq!(there, Some(Code::WalletExists));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn wallet_invoices() {
		// An invoice: made by the wallet that is to be paid, paid by a
		// slate of its number, answered once, while it is open, for the
		// amount it asks; and the payment, when a block has it, is its row's.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let (number, row) = paid.invoice(700, b"order 12", 1_000).unwrap();
		let open = paid.row_of(row).unwrap();
		assert_eq!(
			(open.kind, open.amount, open.stage, open.slate, open.key),
			(Kind::Invoice, 700, Stage::Begun, Some(number), None)
		);
		assert_eq!(paid.note(row), Some(&b"order 12"[..]));
		assert_eq!(
			paid.invoice_of(&number).map(|i| (i.amount, i.until, i.row)),
			Some((700, 1_000, row))
		);
		assert!(!paid.answered_slate(&number));
		// Kept as it is, in the wallet's file.
		let again = Wallet::from_records(&paid.records()).unwrap();
		assert_eq!(again.invoice_of(&number), paid.invoice_of(&number));
		assert_eq!(again.row_of(row), paid.row_of(row));
		// Paid: by a slate of the invoice's number, once.
		let slate = payer.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		assert_eq!((slate.id, slate.amount), (number, 700));
		assert_eq!(
			payer.pay_invoice(number, 700, Fee::Total(5)).err(),
			Some(Unable::Paying)
		);
		// Its row says that it pays an invoice, whose number is its slate's
		// id: kept so in the payer's file. One that pays no invoice says
		// not.
		let paying = |wallet: &Wallet| {
			let rows = wallet
				.rows()
				.into_iter()
				.filter(|row| row.kind == Kind::Sent);
			rows.map(|row| (row.slate, row.invoice)).collect::<Vec<_>>()
		};
		assert_eq!(paying(&payer), [(Some(number), true)]);
		let kept = Wallet::from_records(&payer.records()).unwrap();
		assert_eq!(paying(&kept), [(Some(number), true)]);
		let mut plain = Wallet::from_records(&payer.records()).unwrap();
		let other = plain.begin(300, Fee::Total(5), b"", b"").unwrap();
		let rows = paying(&plain);
		assert_eq!(rows[1], (Some(other.id), false));
		// Not for another amount, nor once its time is past.
		let other = Slate {
			amount: 699,
			..slate.clone()
		};
		assert_eq!(paid.answer(&other, &none, 10).err(), Some(Unable::Amount));
		assert_eq!(
			paid.answer(&slate, &none, 1_000).err(),
			Some(Unable::Expired)
		);
		// Answered on its own row, with the invoice's note kept; and not
		// again.
		let answer = paid.answer(&slate, &none, 10).unwrap();
		let answered = paid.row_of(row).unwrap();
		assert_eq!(
			(answered.kind, answered.stage),
			(Kind::Invoice, Stage::Begun)
		);
		assert_eq!(answered.key, paid.key_of(&answer.to.unwrap()));
		assert_eq!(paid.note(row), Some(&b"order 12"[..]));
		assert_eq!(paid.rows().len(), 1);
		// (A slate of it that comes again is answered as before: as
		// wallet_invoice_answered_again shows.)
		assert!(!paid.answered_slate(&number));
		assert_eq!(paid.invoicing(&slate, 10), Some(super::Invoicing::Again));
		// Its time going by does not give up one that was answered.
		assert_eq!(paid.expire_invoices(5_000), Vec::<u32>::new());
		// The payment, in a block: the invoice's row is paid.
		let payment = payer.finish(&answer, None).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		paid.follow(&chain);
		assert!(matches!(
			paid.row_of(row).unwrap().stage,
			Stage::Confirmed(_)
		));
		let told = paid.take_settled();
		let invoiced = matches!(told[..], [Settled::Invoiced(of, 700, _)] if of == number);
		assert!(invoiced, "{told:?}");
		assert_eq!(paid.balance().spendable + paid.balance().pending, 700);
		// One that asks for no amount is paid what the one who pays says.
		let (any, row) = paid.invoice(0, b"", 2_000).unwrap();
		let slate = payer.pay_invoice(any, 333, Fee::Total(5)).unwrap();
		paid.answer(&slate, &none, 10).unwrap();
		assert_eq!(paid.row_of(row).unwrap().amount, 333);
		// One whose time is past, that no slate answered, is given up,
		// and a slate of it then refused; and one given up is so too.
		let (late, row) = paid.invoice(5, b"", 3_000).unwrap();
		assert_eq!(paid.expire_invoices(2_999), Vec::<u32>::new());
		assert_eq!(paid.expire_invoices(3_000), vec![row]);
		assert_eq!(paid.row_of(row).unwrap().stage, Stage::Cancelled);
		let slate = payer.pay_invoice(late, 5, Fee::Total(5)).unwrap();
		assert_eq!(paid.answer(&slate, &none, 10).err(), Some(Unable::Invoiced));
		let (given_up, row) = paid.invoice(5, b"", 3_000).unwrap();
		assert_eq!(paid.cancel(row, None), Ok(None));
		assert_eq!(paid.row_of(row).unwrap().stage, Stage::Cancelled);
		let slate = payer.pay_invoice(given_up, 5, Fee::Total(5)).unwrap();
		assert_eq!(paid.answer(&slate, &none, 10).err(), Some(Unable::Invoiced));
		// One that was answered is waited for no longer once given up:
		// what is paid of it all the same is the wallet's, found by its
		// key, as any output is.
		let (answered, row) = paid.invoice(9, b"", 3_000).unwrap();
		let slate = payer.pay_invoice(answered, 9, Fee::Total(5)).unwrap();
		let answer = paid.answer(&slate, &none, 10).unwrap();
		assert_eq!(paid.cancel(row, None), Ok(None));
		assert_eq!(paid.row_of(row).unwrap().stage, Stage::Cancelled);
		let late = payer.finish(&answer, None).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![late]);
		paid.follow(&chain);
		let had: u64 = paid.outputs().map(|(_, owned)| owned.amount).sum();
		assert_eq!(had, 700 + 9);
		// Long after their time, those that wait for nothing are let go
		// of: a slate of one is then as any other.
		paid.expire_invoices(3_000 + super::INVOICES_KEPT);
		assert_eq!(paid.invoice_of(&given_up), None);
		assert!(
			paid.invoice_of(&any).is_some(),
			"one answered and not paid waits"
		);
	}

	#[test]
	fn wallet_invoice_answered_again() {
		// An invoice whose answer was lost on the way: the payer gives
		// up, and pays it again, by another slate of the same number; and
		// is answered again with the same key, and the invoice is paid.
		use super::Invoicing;
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let (number, row) = paid.invoice(700, b"", 1_000).unwrap();
		let first = payer.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		assert_eq!(paid.invoicing(&first, 10), Some(Invoicing::Open));
		let lost = paid.answer(&first, &none, 10).unwrap();
		let keys = paid.keys.len();
		payer.abandon(&first.id);
		let second = payer.pay_invoice(number, 700, Fee::Total(7)).unwrap();
		assert_eq!(second.id, number);
		// (Of the same payer: the tag of a payment of an invoice is the
		// same each time the wallet pays it.)
		assert_eq!(second.tag, first.tag);
		assert_eq!(paid.invoicing(&second, 10), Some(Invoicing::Again));
		// Answered again, as it was, with nothing kept anew; even past
		// the invoice's time, as the answer waits to be paid till then.
		let answer = paid.answer(&second, &none, 2_000).unwrap();
		assert_eq!((answer.to, answer.memo), (lost.to, lost.memo));
		assert_eq!(paid.keys.len(), keys);
		assert_eq!(paid.rows().len(), 1);
		// Not one of another amount, nor one answered already.
		let other = Slate {
			amount: 701,
			..second.clone()
		};
		assert_eq!(paid.invoicing(&other, 10), Some(Invoicing::Refused));
		assert_eq!(paid.answer(&other, &none, 10).err(), Some(Unable::Invoiced));
		assert_eq!(paid.invoicing(&answer, 10), Some(Invoicing::Refused));
		// The payment, in a block: the invoice's row is paid, and a slate
		// of it after is refused.
		let payment = payer.finish(&answer, None).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		paid.follow(&chain);
		assert!(matches!(
			paid.row_of(row).unwrap().stage,
			Stage::Confirmed(_)
		));
		assert_eq!(paid.invoicing(&second, 10), Some(Invoicing::Refused));
		assert_eq!(
			paid.answer(&second, &none, 10).err(),
			Some(Unable::Invoiced)
		);
		// One that asks no amount, answered for one: a slate of another
		// amount is never answered (were that paid, the invoice would not
		// be), nor any once the invoice is given up.
		let (any, row) = paid.invoice(0, b"", 1_000).unwrap();
		let slate = payer.pay_invoice(any, 333, Fee::Total(5)).unwrap();
		paid.answer(&slate, &none, 10).unwrap();
		let more = Slate {
			amount: 444,
			..slate.clone()
		};
		assert_eq!(paid.answer(&more, &none, 10).err(), Some(Unable::Invoiced));
		assert_eq!(paid.invoicing(&slate, 10), Some(Invoicing::Again));
		assert_eq!(paid.cancel(row, None), Ok(None));
		assert_eq!(paid.invoicing(&slate, 10), Some(Invoicing::Refused));
		assert_eq!(paid.answer(&slate, &none, 10).err(), Some(Unable::Invoiced));
		// Of no invoice: nothing to say.
		let plain = payer.begin(5, Fee::Total(5), b"", b"").unwrap();
		assert_eq!(paid.invoicing(&plain, 10), None);
	}

	#[test]
	fn wallet_invoice_answered_again_proves_no_payment_for_another_payer() {
		// An invoice whose string a second payer has too: the first pays
		// it, and the second, who asks of the same number and amount and
		// never pays, is to hold no proof that it paid. Were it answered
		// again with the same key, the output that the first made would
		// be the second's proof as well.
		let mut chain = Chain::new(network());
		let (mut first, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		let mut second = Wallet::new([3; 16]);
		first.follow(&chain);
		second.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut first, Vec::new());
			first.follow(&chain);
			second.follow(&chain);
		}
		for _ in 0..2 {
			grow_own(&mut chain, &mut second, Vec::new());
			first.follow(&chain);
			second.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let (number, _) = paid.invoice(700, b"", 1_000).unwrap();
		let slate_a = first.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		let answer_a = paid.answer(&slate_a, &none, 10).unwrap();
		let slate_b = second.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		assert_ne!(slate_b.tag, slate_a.tag);
		// Refused: then the second has nothing to prove, as it should be.
		let Ok(answer_b) = paid.answer(&slate_b, &none, 10) else {
			return;
		};
		// The second finishes its own, which goes into no block; the
		// first's does.
		second.finish(&answer_b, None).unwrap();
		let row_b = second.rows().last().unwrap().number;
		let payment = first.finish(&answer_a, None).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		first.follow(&chain);
		second.follow(&chain);
		let height = chain.height();
		let header = chain.header(&chain.at(height).unwrap()).unwrap();
		let held = &second.payments()[&row_b];
		let proof = &held.proof;
		let proves = held.proven && proof.check(&header.before, &header.statement).is_ok();
		assert!(
			!proves,
			"the second payer, who paid nothing, holds a proof that it paid: {:?}",
			proof.parties() == Some((second.online_id(), paid.online_id()))
		);
	}

	#[test]
	fn wallet_invoice_answered_again_proves_nothing_made_by_hand() {
		// The second payer of an invoice that was answered again need
		// not finish its slate, nor have its wallet find the output: the
		// receipt that it was given, its own word, and the way up to the
		// output that the first made, which any node has, are a proof.
		// That the wallet finds only its own outputs is not enough; no
		// receipt is to be given that is of an output another pays.
		let mut chain = Chain::new(network());
		let (mut first, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		let mut second = Wallet::new([3; 16]);
		first.follow(&chain);
		second.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut first, Vec::new());
			first.follow(&chain);
			second.follow(&chain);
		}
		for _ in 0..2 {
			grow_own(&mut chain, &mut second, Vec::new());
			first.follow(&chain);
			second.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let (number, _) = paid.invoice(700, b"", 1_000).unwrap();
		let slate_a = first.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		let answer_a = paid.answer(&slate_a, &none, 10).unwrap();
		let slate_b = second.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		// Refused: then the second has nothing to make a proof of.
		let Ok(answer_b) = paid.answer(&slate_b, &none, 10) else {
			return;
		};
		// The first pays; the second does nothing more with its slate.
		let payment = first.finish(&answer_a, None).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		first.follow(&chain);
		let (made, position) = (first.payments().values())
			.find_map(|payment| payment.landed)
			.unwrap();
		// The proof, made by hand of what the second holds.
		let output = Output {
			key: answer_b.to.unwrap(),
			amount: answer_b.amount,
			memo: answer_b.memo,
		};
		let secret = second.begun[&number].secret;
		let digest = crate::proofs::Paid {
			output: &output,
			slate: &number,
			tag: &slate_b.tag,
			note: &answer_b.note,
			name: &answer_b.name,
		}
		.digest();
		let receipt = answer_b.receipt.clone().unwrap();
		let Some(payer) = receipt.answered(&second.identity(), &digest) else {
			return;
		};
		let height = chain.height();
		let proof = crate::proofs::Proof {
			made,
			at: height,
			position,
			output,
			path: chain.outputs().beside(position),
			names: chain.names().root(),
			next: chain.outputs().next(),
			claim: crate::proofs::Claim::Payment {
				secret,
				slate: number,
				note: answer_b.note.clone(),
				name: answer_b.name.clone(),
				bundle: answer_b.bundle.clone(),
				receipt,
				payer,
			},
		};
		let header = chain.header(&chain.at(height).unwrap()).unwrap();
		assert!(
			proof.check(&header.before, &header.statement).is_err(),
			"a proof made by hand says that {:?} paid {:?}, of the first payer's output",
			proof.parties().map(|(from, _)| from == second.online_id()),
			proof.parties().map(|(_, to)| to == paid.online_id())
		);
	}

	#[test]
	fn wallet_invoice_answered_again_for_another_payer_after_restart() {
		// Whom an invoice was first answered for is kept with the
		// invoice, in the wallet's store: a wallet read again from it
		// answers another payer of that invoice no more than it did
		// before.
		use super::Invoicing;
		let mut chain = Chain::new(network());
		let (mut first, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		let mut second = Wallet::new([3; 16]);
		first.follow(&chain);
		second.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut first, Vec::new());
			first.follow(&chain);
			second.follow(&chain);
		}
		for _ in 0..2 {
			grow_own(&mut chain, &mut second, Vec::new());
			first.follow(&chain);
			second.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let (number, _) = paid.invoice(700, b"", 1_000).unwrap();
		let slate_a = first.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		paid.answer(&slate_a, &none, 10).unwrap();
		let mut paid = Wallet::from_records(&paid.records()).unwrap();
		let slate_b = second.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		assert_ne!(
			paid.invoicing(&slate_b, 10),
			Some(Invoicing::Again),
			"read again, the wallet would answer another payer as the first"
		);
		assert!(
			paid.answer(&slate_b, &none, 10).is_err(),
			"read again, the wallet answered another payer with the first's key"
		);
	}

	#[test]
	fn wallet_invoice_answered_again_proves_one_payment_for_one_note() {
		// A payer whose wallet is changed, given an invoice: it is
		// answered, and asks again by a slate of the same number, amount
		// and tag, but of another note; then pays once. Were the second
		// answered with a receipt of that note, the one output would be
		// its proof of two payments, each for what its note says: of
		// which the wallet paid was paid one. An invoice is answered again
		// as it was, or not at all.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let (number, _) = paid.invoice(700, b"", 1_000).unwrap();
		let slate = payer.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		let secret = payer.begun[&number].secret;
		let answer = paid.answer(&slate, &none, 10).unwrap();
		// The same slate, but for the note: by hand, as no wallet makes it.
		let noted = Slate {
			note: b"order 2".to_vec(),
			..slate.clone()
		};
		// Refused: then there is one receipt, and one proof.
		let Ok(other) = paid.answer(&noted, &none, 10) else {
			return;
		};
		// The one payment, in a block: proven by the payer's wallet, for
		// the note that it was first answered for.
		let payment = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		payer.follow(&chain);
		paid.follow(&chain);
		assert!(proven_on(&payer, row, &chain));
		assert_eq!(paid.balance().spendable + paid.balance().pending, 700);
		let (made, position) = payer.payments()[&row].landed.unwrap();
		// The second proof, made by hand of the second answer: of the
		// same output, and the other note.
		let output = Output {
			key: other.to.unwrap(),
			amount: other.amount,
			memo: other.memo,
		};
		let digest = crate::proofs::Paid {
			output: &output,
			slate: &number,
			tag: &noted.tag,
			note: &noted.note,
			name: &other.name,
		}
		.digest();
		let receipt = other.receipt.clone().unwrap();
		// (A receipt that is not of that note is none for it.)
		let Some(word) = receipt.answered(&payer.identity(), &digest) else {
			return;
		};
		let height = chain.height();
		let proof = crate::proofs::Proof {
			made,
			at: height,
			position,
			output,
			path: chain.outputs().beside(position),
			names: chain.names().root(),
			next: chain.outputs().next(),
			claim: crate::proofs::Claim::Payment {
				secret,
				slate: number,
				note: noted.note.clone(),
				name: other.name.clone(),
				bundle: other.bundle.clone(),
				receipt,
				payer: word,
			},
		};
		let header = chain.header(&chain.at(height).unwrap()).unwrap();
		let first = &payer.payments()[&row].proof;
		assert!(
			proof.check(&header.before, &header.statement).is_err(),
			"one payment of 700 is proven twice, of the same output ({}), \
			 from the same payer to the same wallet ({}): for {:?} and for {:?}",
			proof.output == first.output && proof.position == first.position,
			proof.parties() == first.parties(),
			String::from_utf8_lossy(&slate.note),
			String::from_utf8_lossy(&noted.note)
		);
	}

	/// Whether a second proof holds against the last block of `chain`,
	/// made by hand of `other`: an answer of the wallet paid that is not
	/// the one that `payer` finished, on its row `row`, by the one
	/// payment that a block has. It is of the output that `other` says
	/// is to be paid, where that one payment's is, and of `note` and
	/// `name`, which are what `other` was asked for. Not, where the
	/// receipt of `other` is not of those: then there is nothing to make
	/// it of.
	fn proven_twice(
		(payer, row): (&Wallet, u32),
		chain: &Chain,
		other: &Slate,
		(note, name): (&[u8], &[u8]),
	) -> bool {
		let first = &payer.payments()[&row].proof;
		let crate::proofs::Claim::Payment { secret, .. } = &first.claim else {
			return false;
		};
		let (Some(key), Some(receipt)) = (other.to, other.receipt.clone()) else {
			return false;
		};
		let output = Output {
			key,
			amount: other.amount,
			memo: other.memo,
		};
		let digest = crate::proofs::Paid {
			output: &output,
			slate: &other.id,
			tag: &other.tag,
			note,
			name,
		}
		.digest();
		let Some(word) = receipt.answered(&payer.identity(), &digest) else {
			return false;
		};
		let proof = crate::proofs::Proof {
			output,
			claim: crate::proofs::Claim::Payment {
				secret: *secret,
				slate: other.id,
				note: note.to_vec(),
				name: name.to_vec(),
				bundle: other.bundle.clone(),
				receipt,
				payer: word,
			},
			..first.clone()
		};
		let header = chain.header(&chain.at(chain.height()).unwrap()).unwrap();
		proof.parties() == first.parties() && proof.check(&header.before, &header.statement).is_ok()
	}

	#[test]
	fn wallet_invoice_answered_again_proves_one_payment_to_one_name() {
		// As of the note, so of the name. The payer of an invoice, whose
		// wallet is changed, is answered; and asks again by a slate of the
		// same number, amount, tag and note, which says besides that it
		// is paid to a name: one that stands for the wallet paid, as any
		// name does whose holder has it say so. Then it pays once. Were
		// the second answered with a receipt of that name, the one output
		// would be its proof of two payments, one to the address and one
		// to the name, with no note to tell them apart. A wallet that
		// holds the note alone to what it first answered is not held to
		// this.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let id = paid.online_id();
		let shop = Name::new("shop").unwrap();
		let ours = |name: &Name| (*name == shop).then_some(id);
		let (number, _) = paid.invoice(700, b"", 1_000).unwrap();
		let slate = payer.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		let answer = paid.answer(&slate, &ours, 10).unwrap();
		assert!(answer.name.is_empty());
		// The same slate, but for the name: by hand, as no wallet makes it.
		let named = Slate {
			name: b"@shop".to_vec(),
			..slate.clone()
		};
		// Refused: then there is one receipt, and one proof.
		let Ok(other) = paid.answer(&named, &ours, 10) else {
			return;
		};
		let payment = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		payer.follow(&chain);
		paid.follow(&chain);
		assert!(proven_on(&payer, row, &chain));
		assert_eq!(paid.balance().spendable + paid.balance().pending, 700);
		assert!(
			!proven_twice((&payer, row), &chain, &other, (b"", b"@shop")),
			"one payment of 700 is proven twice, of the one output: as paid to the \
			 wallet's address, and as paid to {:?}",
			String::from_utf8_lossy(&named.name)
		);
	}

	#[test]
	fn wallet_invoice_answered_again_proves_one_payment_as_its_name_changes() {
		// What a receipt is of is not the slate's alone: the name that it
		// says is as the chain has it when the slate is answered. So the
		// very slate that was answered, to the byte, come again, may be
		// answered for another thing. A payer whose wallet is changed
		// asks by a slate that says a name which is another's (its own,
		// say): it is answered, as paid to no name. It has the name stand
		// for the wallet paid, and sends the same slate again; then pays
		// once. Were the second answered with a receipt of that name,
		// the one output would be its proof of two payments. A wallet
		// that holds the second slate to the note and the name that the
		// first said is not held to this: only what was signed tells.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let id = paid.online_id();
		let shop = Name::new("shop").unwrap();
		let theirs = |name: &Name| (*name == shop).then_some([9; 32]);
		let ours = |name: &Name| (*name == shop).then_some(id);
		let (number, _) = paid.invoice(700, b"", 1_000).unwrap();
		let slate = payer.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		// (By hand, as no wallet makes it: an invoice is paid to no name.)
		let named = Slate {
			name: b"@shop".to_vec(),
			..slate.clone()
		};
		// Refused: then nothing is answered twice.
		let Ok(answer) = paid.answer(&named, &theirs, 10) else {
			return;
		};
		assert!(answer.name.is_empty());
		// The name is the wallet's now: and the same slate comes again.
		let Ok(other) = paid.answer(&named, &ours, 20) else {
			return;
		};
		let payment = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		payer.follow(&chain);
		paid.follow(&chain);
		assert!(proven_on(&payer, row, &chain));
		assert_eq!(paid.balance().spendable + paid.balance().pending, 700);
		assert!(
			!proven_twice((&payer, row), &chain, &other, (b"", b"@shop")),
			"one payment of 700 is proven twice, of the one output, by one slate \
			 sent twice: as paid to the wallet's address, and as paid to {:?}",
			String::from_utf8_lossy(&named.name)
		);
	}

	#[test]
	fn wallet_invoice_answered_again_for_another_note_after_restart() {
		// What an invoice was first answered for is to be kept with the
		// invoice, in the wallet's store, as whom it was answered for is:
		// a wallet read again from it answers a slate of another note no
		// more than it did before. Were what it holds a second slate to
		// kept in mind alone, the payer would only wait for the node to
		// be started again, or ask of a wallet that was.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let (number, _) = paid.invoice(700, b"", 1_000).unwrap();
		let slate = payer.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		let answer = paid.answer(&slate, &none, 10).unwrap();
		let mut paid = Wallet::from_records(&paid.records()).unwrap();
		let noted = Slate {
			note: b"order 2".to_vec(),
			..slate.clone()
		};
		// Refused: then there is one receipt, and one proof.
		let Ok(other) = paid.answer(&noted, &none, 10) else {
			return;
		};
		let payment = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		payer.follow(&chain);
		assert!(proven_on(&payer, row, &chain));
		assert!(
			!proven_twice((&payer, row), &chain, &other, (b"order 2", b"")),
			"read again from its store, the wallet answered again for another note: \
			 one payment of 700 is proven twice, for {:?} and for {:?}",
			String::from_utf8_lossy(&slate.note),
			String::from_utf8_lossy(&noted.note)
		);
	}

	#[test]
	fn wallet_invoice_first_answered_signs_no_note_that_it_does_not_keep() {
		// No second asking is needed for the wallet to sign what it never
		// saw. An invoice is made for a note of the wallet's own, which
		// its row keeps; and the first slate of it, of a payer whose
		// wallet is changed, says another. The slate's note is kept
		// nowhere (the invoice's stays): were the receipt of it, the
		// payer's proof would say that the wallet was paid for what it
		// never asked to be, and its owner could not so much as read
		// what was signed in its name. (Of a payment that is of no
		// invoice the slate's note is kept on its row, and seen.) To hold
		// a slate that comes again to what was first answered does
		// nothing here: this is what was first answered.
		let mut paid = Wallet::new([2; 16]);
		let none = |_: &Name| None;
		let (number, row) = paid.invoice(700, b"one hat", 1_000).unwrap();
		// (By hand, as no wallet makes it: an invoice is paid with no note.)
		let noted = Slate::begun(number, (700, 5), [5; 32], b"ten hats", b"");
		// Refused: then nothing is signed.
		let Ok(answer) = paid.answer(&noted, &none, 10) else {
			return;
		};
		let output = Output {
			key: answer.to.unwrap(),
			amount: answer.amount,
			memo: answer.memo,
		};
		let said = crate::proofs::Paid {
			output: &output,
			slate: &number,
			tag: &noted.tag,
			note: &noted.note,
			name: &[],
		};
		let receipt = answer.receipt.clone().unwrap();
		let kept = paid.note(row).map(<[u8]>::to_vec).unwrap_or_default();
		assert!(
			!receipt.verify(&said) || kept == noted.note,
			"the wallet signed that it is to be paid for {:?}, of an invoice that \
			 it made for {:?}: which is all that it keeps",
			String::from_utf8_lossy(&noted.note),
			String::from_utf8_lossy(&kept)
		);
	}

	#[test]
	fn wallet_invoice_paid_again_proves_the_payment_that_landed() {
		// A payer whose payment of an invoice the node did not take, and
		// which pays the invoice again: it is answered again with the
		// same key, and so its two payments are of one output. That which
		// lands is the second, and it is the second that is proven; not
		// the first, which was given up and is in no block.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let (number, _) = paid.invoice(700, b"", 1_000).unwrap();
		let slate = payer.pay_invoice(number, 700, Fee::Total(5)).unwrap();
		let answer = paid.answer(&slate, &none, 10).unwrap();
		let given_up = payer.finish(&answer, None).unwrap();
		let row_given_up = payer.rows().last().unwrap().number;
		payer.release(&given_up.id());
		assert_eq!(payer.row_of(row_given_up).unwrap().stage, Stage::Cancelled);
		let again = payer.pay_invoice(number, 700, Fee::Total(7)).unwrap();
		let Ok(answer) = paid.answer(&again, &none, 10) else {
			return;
		};
		let payment = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		assert_ne!(row, row_given_up);
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		payer.follow(&chain);
		let proven = |number: u32| {
			payer
				.payments()
				.get(&number)
				.is_some_and(|held| held.proven)
		};
		assert!(
			proven(row) && !proven(row_given_up),
			"the payment that landed is proven: {}; the one given up: {}",
			proven(row),
			proven(row_given_up)
		);
	}

	/// Whether the payment of the row `row` of `payer` is in a block of
	/// `chain`, and its proof whole and good against the chain's last
	/// block.
	fn proven_on(payer: &Wallet, row: u32, chain: &Chain) -> bool {
		let Some(held) = payer.payments().get(&row) else {
			return false;
		};
		let header = chain.header(&chain.at(chain.height()).unwrap()).unwrap();
		held.landed.is_some()
			&& held.proven
			&& (held.proof.check(&header.before, &header.statement)).is_ok()
	}

	#[test]
	fn wallet_given_up_lands_after_all() {
		// A payment by slate that spends what two blocks paid, and the
		// chain goes over to a branch without the second: no block takes
		// the payment there, and it is given up. Then the chain comes back
		// to the first branch, and a block of it has the payment after
		// all. It landed, and is proven, as if it had never been given up.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		grow_own(&mut chain, &mut payer, Vec::new());
		payer.follow(&chain);
		let mut other = branch(&chain, 1);
		grow_own(&mut chain, &mut payer, Vec::new());
		payer.follow(&chain);
		paid.follow(&chain);
		let none = |_: &Name| None;
		let slate = payer
			.begin(subsidy(1) + 5, Fee::Total(5), b"", b"")
			.unwrap();
		let answer = paid.answer(&slate, &none, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		assert_eq!(payment.inputs.len(), 2);
		let row = payer.rows().last().unwrap().number;
		for tag in 1..=2 {
			grow(&mut other, &[8; 32], tag, Vec::new());
		}
		payer.follow(&other);
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Cancelled);
		let _ = payer.take_settled();
		// Back to the first branch, which is longer now, and has it.
		grow(&mut chain, &[8; 32], 0, vec![payment.clone()]);
		grow(&mut chain, &[8; 32], 1, Vec::new());
		payer.follow(&chain);
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Confirmed(3));
		let sent = Settled::Sent(payment.id(), subsidy(1) + 5, 3);
		assert!(payer.take_settled().contains(&sent));
		assert!(
			proven_on(&payer, row, &chain),
			"the payment given up and then in a block is not proven: {:?}",
			payer
				.payments()
				.get(&row)
				.map(|held| (held.landed, held.proven))
		);
		// And what it spent is spent, not the wallet's to spend again.
		let spent: Vec<u64> = payment.spends().collect();
		assert!(
			(payer.outputs())
				.filter(|(position, _)| spent.contains(position))
				.all(|(_, owned)| matches!(owned.state, State::Spent(3)))
		);
	}

	#[test]
	fn wallet_given_up_found_by_scan() {
		// A payment by slate that the node did not take: given up, and
		// what it spent is the wallet's again. A miner that had it puts
		// it in a block all the same, which the wallet comes to by
		// reading the chain all again. It landed, and is proven.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		let answer = paid.answer(&slate, &none, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		payer.release(&payment.id());
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Cancelled);
		let _ = payer.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![payment.clone()]);
		payer.scan(&chain);
		payer.prove(chain.height(), chain.outputs(), chain.names());
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Confirmed(3));
		let sent = Settled::Sent(payment.id(), 700, 3);
		assert!(payer.take_settled().contains(&sent));
		assert!(
			proven_on(&payer, row, &chain),
			"the payment given up and found by a scan is not proven: {:?}",
			payer
				.payments()
				.get(&row)
				.map(|held| (held.landed, held.proven))
		);
	}

	#[test]
	fn wallet_given_up_lands_instead_of_the_next() {
		// A payment by slate that the node did not take, given up; and
		// another made of the same coins, which is sent. A miner that
		// had the first puts that in a block instead. It is the first
		// that landed, and is proven: the other is given up, being in no
		// block, nor ever to be.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		grow_own(&mut chain, &mut payer, Vec::new());
		payer.follow(&chain);
		paid.follow(&chain);
		let none = |_: &Name| None;
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		let answer = paid.answer(&slate, &none, 0).unwrap();
		let first = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		payer.release(&first.id());
		let next = payer.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		let row_next = payer.rows().last().unwrap().number;
		assert_eq!(
			next.spends().collect::<Vec<_>>(),
			first.spends().collect::<Vec<_>>()
		);
		let _ = payer.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		payer.follow(&chain);
		let settled: Vec<Settled> = (payer.take_settled().into_iter())
			.filter(|settled| matches!(settled, Settled::Sent(..)))
			.collect();
		assert_eq!(settled, [Settled::Sent(first.id(), 700, 2)]);
		let stages = (
			payer.row_of(row).unwrap().stage,
			payer.row_of(row_next).unwrap().stage,
		);
		assert_eq!(stages, (Stage::Confirmed(2), Stage::Cancelled));
		assert!(proven_on(&payer, row, &chain));
		assert!(payer.sent().is_empty());
	}

	#[test]
	fn wallet_given_up_lands_instead_of_one_that_spends_more() {
		// A payment by slate of one coin, given up; and another made of
		// that coin and one more, which is sent. A miner that had the
		// first puts that in a block instead. The other is in no block,
		// nor ever to be, its first coin being spent: and so the coin
		// that it alone spent is the wallet's to spend again, not held
		// for a transaction that the wallet sends no longer.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		let answer = paid.answer(&slate, &none, 0).unwrap();
		let first = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		payer.release(&first.id());
		let next = payer.pay(&[9; 32], subsidy(1) + 5, Fee::Total(0)).unwrap();
		let row_next = payer.rows().last().unwrap().number;
		let (of_first, of_next): (Vec<u64>, Vec<u64>) =
			(first.spends().collect(), next.spends().collect());
		assert_eq!((of_first.len(), of_next.len()), (1, 2));
		assert!(of_next.contains(&of_first[0]));
		let other = *of_next.iter().find(|at| **at != of_first[0]).unwrap();
		let _ = payer.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		payer.follow(&chain);
		// It is the first that landed, and the other is given up.
		let stages = (
			payer.row_of(row).unwrap().stage,
			payer.row_of(row_next).unwrap().stage,
		);
		assert_eq!(stages, (Stage::Confirmed(3), Stage::Cancelled));
		// And blocks after it, which change nothing of this.
		for tag in 1..=2 {
			grow(&mut chain, &[8; 32], tag, Vec::new());
			payer.follow(&chain);
		}
		let held = (payer.outputs())
			.find(|(position, _)| *position == other)
			.map(|(_, owned)| owned.state);
		assert_eq!(
			(held, payer.sent(), payer.balance().locked),
			(Some(State::Unspent), Vec::new(), 0),
			"the coin that only the payment that did not land spent is held as \
			 sent still, by a transaction that no block is ever to have"
		);
	}

	#[test]
	fn wallet_given_up_lands_instead_of_two_that_each_spend_part() {
		// A payment of two coins, given up; and two more made after it, of
		// one of those coins each, which are sent. A miner that had the
		// first puts that in a block instead. Neither of the two is in a
		// block, nor ever to be, its coin being spent: so neither is told
		// as in one, nor its row confirmed, whichever of them the first is
		// held to be a version of.
		let mut chain = Chain::new(network());
		let mut payer = Wallet::new([1; 16]);
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let paid = subsidy(1) + 5;
		let first = payer.pay(&[9; 32], paid, Fee::Total(5)).unwrap();
		let row = payer.rows().last().unwrap().number;
		payer.release(&first.id());
		let one = payer.pay(&[7; 32], 700, Fee::Total(5)).unwrap();
		let row_one = payer.rows().last().unwrap().number;
		let two = payer.pay(&[6; 32], 900, Fee::Total(5)).unwrap();
		let row_two = payer.rows().last().unwrap().number;
		let spends = |transaction: &Transaction| transaction.spends().collect::<Vec<u64>>();
		let (of_first, of_one, of_two) = (spends(&first), spends(&one), spends(&two));
		assert_eq!((of_first.len(), of_one.len(), of_two.len()), (2, 1, 1));
		assert!(of_first.contains(&of_one[0]) && of_first.contains(&of_two[0]));
		assert_ne!(of_one, of_two);
		let _ = payer.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		payer.follow(&chain);
		// It is the first that landed.
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Confirmed(3));
		let settled: Vec<Settled> = (payer.take_settled().into_iter())
			.filter(|settled| matches!(settled, Settled::Sent(..) | Settled::SentBy(..)))
			.collect();
		let stages = [
			payer.row_of(row_one).unwrap().stage,
			payer.row_of(row_two).unwrap().stage,
		];
		let in_a_block = |stage: &Stage| matches!(stage, Stage::Confirmed(_) | Stage::By(_));
		assert!(
			settled == [Settled::Sent(first.id(), paid, 3)] && !stages.iter().any(in_a_block),
			"a payment that no block has, nor ever is to have, its coin being spent by \
			 the one that landed, is told as in a block: the rows of the two are {:?}, \
			 and what is told as sent is {:?} (the first is {:?})",
			stages,
			settled,
			first.id()
		);
	}

	#[test]
	fn wallet_given_up_lands_instead_of_two_that_each_spend_more() {
		// A payment of two coins, given up; and two more made after it,
		// each of one of those coins and one more of its own, which are
		// sent. A miner that had the first puts that in a block instead.
		// Neither of the two is ever to be in a block: and the coin that
		// each alone spent is the wallet's to spend again, of the one that
		// the first is held to be a version of and of the other alike.
		let mut chain = Chain::new(network());
		let mut payer = Wallet::new([1; 16]);
		payer.follow(&chain);
		for _ in 0..4 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let paid = subsidy(1) + 5;
		let first = payer.pay(&[9; 32], paid, Fee::Total(5)).unwrap();
		payer.release(&first.id());
		// (Each of the first's coins held by a small payment, which is
		// given up in its turn, while the other is spent with one more.)
		let holds = payer.pay(&[5; 32], 700, Fee::Total(5)).unwrap();
		let held = payer.pay(&[5; 32], 800, Fee::Total(5)).unwrap();
		payer.release(&holds.id());
		let one = payer.pay(&[7; 32], paid, Fee::Total(5)).unwrap();
		payer.release(&held.id());
		let two = payer.pay(&[6; 32], paid, Fee::Total(5)).unwrap();
		let spends = |transaction: &Transaction| transaction.spends().collect::<Vec<u64>>();
		let (of_first, of_one, of_two) = (spends(&first), spends(&one), spends(&two));
		assert_eq!((of_first.len(), of_one.len(), of_two.len()), (2, 2, 2));
		let shared = |of: &[u64]| of.iter().filter(|at| of_first.contains(at)).count();
		assert_eq!((shared(&of_one), shared(&of_two)), (1, 1));
		assert!(of_one.iter().all(|at| !of_two.contains(at)));
		let others: Vec<u64> = (of_one.iter().chain(&of_two))
			.filter(|at| !of_first.contains(at))
			.copied()
			.collect();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		payer.follow(&chain);
		// And blocks after it, which change nothing of this.
		for tag in 1..=2 {
			grow(&mut chain, &[8; 32], tag, Vec::new());
			payer.follow(&chain);
		}
		let unspent = (payer.outputs())
			.filter(|(at, owned)| others.contains(at) && owned.state == State::Unspent)
			.count();
		assert_eq!(
			(unspent, payer.sent(), payer.balance().locked),
			(2, Vec::new(), 0),
			"a coin that only a payment that did not land spent is held as sent \
			 still, by a transaction that no block is ever to have"
		);
	}

	#[test]
	fn wallet_given_up_found_by_scan_instead_of_two_that_each_spend_part() {
		// The same two payments, of one coin each of a payment given up
		// that a miner puts in a block all the same: and the wallet comes
		// to it by reading the chain all again, not block by block. The
		// first is found by what it made, and spent both coins: neither
		// of the two is told as in a block, of this height or of no later
		// than now, its coin being gone.
		let mut chain = Chain::new(network());
		let mut payer = Wallet::new([1; 16]);
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let paid = subsidy(1) + 5;
		let first = payer.pay(&[9; 32], paid, Fee::Total(5)).unwrap();
		let row = payer.rows().last().unwrap().number;
		assert_eq!(first.outputs.len(), 2, "a payment with change");
		payer.release(&first.id());
		let one = payer.pay(&[7; 32], 700, Fee::Total(5)).unwrap();
		let row_one = payer.rows().last().unwrap().number;
		let two = payer.pay(&[6; 32], 900, Fee::Total(5)).unwrap();
		let row_two = payer.rows().last().unwrap().number;
		let spends = |transaction: &Transaction| transaction.spends().collect::<Vec<u64>>();
		let (of_first, of_one, of_two) = (spends(&first), spends(&one), spends(&two));
		assert_eq!((of_first.len(), of_one.len(), of_two.len()), (2, 1, 1));
		assert!(of_first.contains(&of_one[0]) && of_first.contains(&of_two[0]));
		assert_ne!(of_one, of_two);
		let _ = payer.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		payer.scan(&chain);
		// It is the first that landed.
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Confirmed(3));
		let settled: Vec<Settled> = (payer.take_settled().into_iter())
			.filter(|settled| matches!(settled, Settled::Sent(..) | Settled::SentBy(..)))
			.collect();
		let stages = [
			payer.row_of(row_one).unwrap().stage,
			payer.row_of(row_two).unwrap().stage,
		];
		let in_a_block = |stage: &Stage| matches!(stage, Stage::Confirmed(_) | Stage::By(_));
		assert!(
			settled == [Settled::Sent(first.id(), paid, 3)] && !stages.iter().any(in_a_block),
			"a payment that no block has, nor ever is to have, its coin being spent by \
			 the one that the scan found, is told as in a block: the rows of the two \
			 are {:?}, and what is told as sent is {:?} (the first is {:?})",
			stages,
			settled,
			first.id()
		);
	}

	#[test]
	fn wallet_given_up_found_by_scan_instead_of_two_that_each_spend_more() {
		// And the two that each spend one coin of the payment given up
		// and one more of its own: the first is in a block all the same,
		// which the wallet comes to by reading the chain all again. It is
		// found by what it made, and spent a coin of each of the two:
		// neither is ever to be in a block, and neither is sent still,
		// with its other coin held for it.
		let mut chain = Chain::new(network());
		let mut payer = Wallet::new([1; 16]);
		payer.follow(&chain);
		for _ in 0..4 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let paid = subsidy(1) + 5;
		let first = payer.pay(&[9; 32], paid, Fee::Total(5)).unwrap();
		let row = payer.rows().last().unwrap().number;
		assert_eq!(first.outputs.len(), 2, "a payment with change");
		payer.release(&first.id());
		// (Each of the first's coins held by a small payment, which is
		// given up in its turn, while the other is spent with one more.)
		let holds = payer.pay(&[5; 32], 700, Fee::Total(5)).unwrap();
		let held = payer.pay(&[5; 32], 800, Fee::Total(5)).unwrap();
		payer.release(&holds.id());
		let one = payer.pay(&[7; 32], paid, Fee::Total(5)).unwrap();
		payer.release(&held.id());
		let two = payer.pay(&[6; 32], paid, Fee::Total(5)).unwrap();
		let spends = |transaction: &Transaction| transaction.spends().collect::<Vec<u64>>();
		let (of_first, of_one, of_two) = (spends(&first), spends(&one), spends(&two));
		assert_eq!((of_first.len(), of_one.len(), of_two.len()), (2, 2, 2));
		let shared = |of: &[u64]| of.iter().filter(|at| of_first.contains(at)).count();
		assert_eq!((shared(&of_one), shared(&of_two)), (1, 1));
		assert!(of_one.iter().all(|at| !of_two.contains(at)));
		let others: Vec<u64> = (of_one.iter().chain(&of_two))
			.filter(|at| !of_first.contains(at))
			.copied()
			.collect();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		payer.scan(&chain);
		// It is the first that landed.
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Confirmed(5));
		let unspent = (payer.outputs())
			.filter(|(at, owned)| others.contains(at) && owned.state == State::Unspent)
			.count();
		assert_eq!(
			(unspent, payer.sent(), payer.balance().locked),
			(2, Vec::new(), 0),
			"a coin that only a payment that did not land spent is held as sent \
			 still, by a transaction that no block is ever to have"
		);
	}

	#[test]
	fn wallet_coin_spent_by_what_it_knows_not_of_lands_not_what_it_sent() {
		// A wallet whose file is an older copy, put back: of before a
		// payment of one coin was sent, which it knows nothing of (as it
		// knows nothing of one given up longer ago than it remembers). It
		// sends another, of that coin and one more: and a block has the
		// first. What it sent is in no block, the block making nothing of
		// what it makes, nor ever to be, its first coin being spent: it is
		// not told as in one, and the coin that it alone spent is the
		// wallet's to spend again.
		let mut chain = Chain::new(network());
		let mut payer = Wallet::new([1; 16]);
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let copy = payer.records();
		let first = payer.pay(&[9; 32], 700, Fee::Total(5)).unwrap();
		let mut old = Wallet::from_records(&copy).unwrap();
		let paid = subsidy(1) + 5;
		let next = old.pay(&[7; 32], paid, Fee::Total(5)).unwrap();
		let row_next = old.rows().last().unwrap().number;
		let (of_first, of_next): (Vec<u64>, Vec<u64>) =
			(first.spends().collect(), next.spends().collect());
		assert_eq!((of_first.len(), of_next.len()), (1, 2));
		assert!(of_next.contains(&of_first[0]));
		assert!(
			next.outputs
				.iter()
				.all(|made| !first.outputs.contains(made))
		);
		let other = *of_next.iter().find(|at| **at != of_first[0]).unwrap();
		let _ = old.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![first.clone()]);
		old.follow(&chain);
		let told = (old.take_settled().into_iter())
			.any(|settled| matches!(settled, Settled::Sent(..) | Settled::SentBy(..)));
		// And blocks after it, which change nothing of this.
		for tag in 1..=2 {
			grow(&mut chain, &[8; 32], tag, Vec::new());
			old.follow(&chain);
		}
		let stage = old.row_of(row_next).unwrap().stage;
		let in_a_block = matches!(stage, Stage::Confirmed(_) | Stage::By(_));
		let held = (old.outputs())
			.find(|(position, _)| *position == other)
			.map(|(_, owned)| owned.state);
		assert_eq!(
			(in_a_block, told, held, old.sent(), old.balance().locked),
			(false, false, Some(State::Unspent), Vec::new(), 0),
			"a payment that no block has is told as in the block that spent one of \
			 its coins otherwise (its row is {:?}), and the coin that it alone spent \
			 is held as sent still",
			stage
		);
	}

	#[test]
	fn wallet_given_up_kept_in_the_file() {
		// What was given up is kept with the wallet: read again from its
		// store, a wallet whose payment lands after all proves it.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		let answer = paid.answer(&slate, &none, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		payer.release(&payment.id());
		let mut payer = Wallet::from_records(&payer.records()).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment.clone()]);
		payer.follow(&chain);
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Confirmed(3));
		assert!(proven_on(&payer, row, &chain));
	}

	#[test]
	fn wallet_slates() {
		// A payment by slate: begun by the wallet that pays, answered
		// by the one that is paid, and finished by the first, once.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let given = subsidy(1);
		// Begun: of an amount that the wallet has, which is not set
		// aside. Not of nothing, nor of more than it has.
		assert_eq!(
			payer.begin(0, Fee::Total(1), b"", b"").err(),
			Some(Unable::Amount)
		);
		assert_eq!(
			payer.begin(2 * given, Fee::Total(1), b"", b"").err(),
			Some(Unable::Short(2 * given))
		);
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		assert_eq!((slate.amount, slate.fee, slate.to), (700, 5, None));
		assert_eq!((payer.begun(), payer.balance().spendable), (1, 2 * given));
		let other = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		assert_ne!(other.id, slate.id);
		// Answered: with the current key of the wallet that is paid,
		// which is then another. Each answer is another key.
		let key = paid.address();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		assert_eq!(
			answer,
			Slate {
				to: Some(key),
				memo: paid.memo_of(paid.key_of(&key).unwrap()),
				receipt: answer.receipt.clone(),
				..slate.clone()
			}
		);
		assert!(answer.receipt.is_some());
		assert_ne!(paid.address(), key);
		let again = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		assert!(again.to != answer.to && again.to.is_some());
		assert_eq!(
			paid.answer(&answer, &|_: &Name| None, 0).err(),
			Some(Unable::Answered)
		);
		let nothing = Slate {
			amount: 0,
			..slate.clone()
		};
		assert_eq!(
			paid.answer(&nothing, &|_: &Name| None, 0).err(),
			Some(Unable::Amount)
		);
		// Finished: not one that is not answered, nor one of another
		// amount, fee or note than it was begun with, nor one that this
		// wallet did not begin.
		assert_eq!(payer.finish(&slate, None).err(), Some(Unable::Unanswered));
		let other = |change: &dyn Fn(&mut Slate)| {
			let mut other = answer.clone();
			change(&mut other);
			other
		};
		let more = other(&|slate| slate.amount = 701);
		assert_eq!(payer.finish(&more, None).err(), Some(Unable::Changed));
		let cheaper = other(&|slate| slate.fee = 4);
		assert_eq!(payer.finish(&cheaper, None).err(), Some(Unable::Changed));
		let noted = other(&|slate| slate.note = b"other".to_vec());
		assert_eq!(payer.finish(&noted, None).err(), Some(Unable::Changed));
		let tagged = other(&|slate| slate.tag[0] ^= 1);
		assert_eq!(payer.finish(&tagged, None).err(), Some(Unable::Changed));
		let stranger = other(&|slate| slate.id = [9; 16]);
		assert_eq!(payer.finish(&stranger, None).err(), Some(Unable::Unknown));
		// Nor one whose receipt is not of what it says is paid (another
		// memo), or of none, or of another wallet than was to be paid.
		let memo = other(&|slate| slate.memo[0] ^= 1);
		assert_eq!(payer.finish(&memo, None).err(), Some(Unable::Receipt));
		let unsigned = other(&|slate| slate.receipt = None);
		assert_eq!(payer.finish(&unsigned, None).err(), Some(Unable::Receipt));
		let whose = Some(payer.online_id());
		assert_eq!(payer.finish(&answer, whose).err(), Some(Unable::Receipt));
		assert_eq!(payer.begun(), 2);
		assert_eq!(paid.finish(&answer, None).err(), Some(Unable::Unknown));
		assert_eq!(payer.begun(), 2);
		// The payment: to the key that the answer says, signed.
		let payment = payer.finish(&answer, None).unwrap();
		assert!(payment.signed());
		assert_eq!(
			(payment.outputs[0].key, payment.outputs[0].amount),
			(key, 700)
		);
		assert_eq!((payment.fee(), payer.begun()), (5, 1));
		// And once: the answer does not pay again.
		assert_eq!(payer.finish(&answer, None).err(), Some(Unable::Unknown));
		// If the node did not take it, it is to be finished yet.
		payer.release(&payment.id());
		payer.reopen(&answer);
		let second = payer.finish(&answer, None).unwrap();
		assert_eq!(second.outputs[0].key, key);
		// One that there is not enough for, when it is finished,
		// something else having been paid meanwhile: it stays begun.
		let large = payer.begin(given, Fee::Total(0), b"", b"").unwrap();
		let answered = paid.answer(&large, &|_: &Name| None, 0).unwrap();
		let between = payer.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		assert_eq!(payer.finish(&answered, None).err(), Some(Unable::Short(0)));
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
	fn wallet_keys_apart() {
		// Nothing is paid to a key that something else is. The node's
		// miner makes each block pay to a key of its own, which the
		// wallet keeps once a block pays it, as one of its own making;
		// a slate is answered with another, and what a payment pays back
		// is to another, each given out once. And a slate answered is
		// paid by an output of its amount, and by no other. (A miner that
		// answered a slate while it made a block once had the block's
		// pay taken for the slate's: the two were of one key.)
		let mut chain = Chain::new(network());
		let mut payer = Wallet::new([1; 16]);
		let (mut paid, mut other) = (Wallet::new([2; 16]), Wallet::new([3; 16]));
		for wallet in [&mut payer, &mut paid, &mut other] {
			wallet.follow(&chain);
		}
		grow_own(&mut chain, &mut payer, Vec::new());
		grow_own(&mut chain, &mut other, Vec::new());
		for wallet in [&mut payer, &mut paid, &mut other] {
			wallet.follow(&chain);
		}
		// Each block that the miner makes, another key: none kept.
		let keys = paid.keys();
		let mined = paid.mined_to();
		let next = paid.mined_to();
		assert!(mined.0 != next.0 && paid.keys() == keys);
		let slate = payer.begin(700, Fee::Total(7), b"", b"").unwrap();
		let answered = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let to = answered.to.unwrap();
		assert!(to != mined.0 && to != next.0);
		assert_eq!(answered.memo, paid.memo_of(paid.key_of(&to).unwrap()));
		// The block that the miner made: what it pays is the wallet's,
		// of its own making, and is no payment of the slate.
		grow_paid(&mut chain, mined, Vec::new());
		paid.follow(&chain);
		assert!(paid.take_settled().is_empty());
		assert_eq!(paid.balance().unverified, 700);
		let key = paid.key_of(&mined.0).unwrap();
		assert_eq!(paid.keys[key as usize].found, None);
		assert_eq!(paid.outputs().next().unwrap().1.key, key);
		// One that another wallet of the phrase mined: the wallet's
		// too, found again.
		let elsewhere = Wallet::new([2; 16]).mined_to();
		grow_paid(&mut chain, elsewhere, Vec::new());
		paid.follow(&chain);
		let key = paid.key_of(&elsewhere.0).unwrap();
		assert!(paid.keys[key as usize].found.is_some());
		assert_eq!(paid.balance().outputs, 2);
		// What a payment pays back is to a key that a slate answered
		// before a block has the payment is not.
		let payment = payer.finish(&answered, None).unwrap();
		assert_eq!(payment.outputs[0].memo, answered.memo);
		let begun = other.begin(100, Fee::Total(7), b"", b"").unwrap();
		let back = payer
			.answer(&begun, &|_: &Name| None, 0)
			.unwrap()
			.to
			.unwrap();
		assert_eq!(payment.outputs.len(), 2);
		assert!(payment.outputs.iter().all(|output| output.key != back));
		// The slate is paid by what it was to be: and told of so.
		grow(&mut chain, &[8; 32], 0, vec![payment.clone()]);
		paid.follow(&chain);
		payer.follow(&chain);
		assert_eq!(paid.take_settled(), [Settled::Received(700, 5)]);
		assert_eq!(payer.take_settled(), [Settled::Sent(payment.id(), 700, 5)]);
		// An output of another amount to the key that a slate was
		// answered with is the wallet's, and pays no slate: and, under a
		// memo that is not the wallet's, is told of as one that a wallet
		// made again from the seed would not find.
		grow(&mut chain, &back, 0, Vec::new());
		payer.follow(&chain);
		let position = chain.outputs().next() - 1;
		let unrecoverable = Settled::Unrecoverable(position, subsidy(6), 6);
		assert_eq!(payer.take_settled(), [unrecoverable]);
		assert!(!payer.is_recoverable(position));
		assert_eq!(payer.balance().unverified, 100);
		assert_eq!(payer.balance().outputs, 2);
		// What was mined is spent as any output is: and kept, and read
		// again, with what each key was made from.
		let copy = paid.records();
		let spent = paid.pay(&[9; 32], 10, Fee::Total(1)).unwrap();
		assert!(spent.signed());
		let read = Wallet::from_records(&paid.records()).unwrap();
		assert_eq!(read.keys, paid.keys);
		assert_eq!(read.balance(), paid.balance());
		// A wallet whose file is an older copy, put back: of before that
		// was sent. When a block has it, which this wallet knows nothing
		// of, the keys that signed it are known to have signed with
		// one-time keys that it cannot tell: they sign with none of the
		// first half again, but from the second, as keys that were found
		// again do.
		let mut old = Wallet::from_records(&copy).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![spent.clone()]);
		old.follow(&chain);
		paid.follow(&chain);
		for input in &spent.inputs {
			let key = old.key_of(&input.key.hash()).unwrap() as usize;
			let (used, found) = (old.keys[key].used, old.keys[key].found);
			assert_eq!(used & ((1 << HALF) - 1), (1 << HALF) - 1);
			assert!(found.is_some());
			assert!(Wallet::leaf_of(used, found).is_none_or(|leaf| leaf >= HALF));
			// (The wallet that sent it knows which it signed with.)
			let sent = &paid.keys[paid.key_of(&input.key.hash()).unwrap() as usize];
			assert_ne!(sent.used & ((1 << HALF) - 1), (1 << HALF) - 1);
		}
	}

	#[test]
	fn wallet_proofs() {
		// A payment by slate, for a note, is proven once a block has it:
		// against the header of that block, by the receipt of the wallet
		// paid and the word of the wallet that paid; and so is a burn. A
		// proof whose output was spent before the wallet came to it is
		// made of the state as it was after the block that made it.
		use crate::proofs::{Beneficiary, Claim};
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		grow_own(&mut chain, &mut payer, Vec::new());
		payer.follow(&chain);
		let slate = payer
			.begin(700, Fee::Total(5), b"deposit 4821", b"")
			.unwrap();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let payment = payer.finish(&answer, Some(paid.online_id())).unwrap();
		let row = payer.rows().last().unwrap().number;
		assert_eq!(payer.note(row), Some(&b"deposit 4821"[..]));
		let received = paid.rows().last().unwrap().number;
		assert_eq!(paid.note(received), Some(&b"deposit 4821"[..]));
		assert!(!payer.payments()[&row].proven);
		// In a block: proven against it.
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		payer.follow(&chain);
		let proven = &payer.payments()[&row];
		assert!(proven.proven);
		let proof = &proven.proof;
		assert_eq!((proof.made, proof.at), (2, 2));
		let header = chain.header(&chain.at(2).unwrap()).unwrap();
		assert_eq!(proof.check(&header.before, &header.statement), Ok(()));
		assert_eq!(proof.parties(), Some((payer.online_id(), paid.online_id())));
		let Claim::Payment { note, .. } = &proof.claim else {
			panic!("a payment");
		};
		assert_eq!(note, b"deposit 4821");
		// Kept, and read again.
		let read = Wallet::from_records(&payer.records()).unwrap();
		assert_eq!(read.payments(), payer.payments());
		// A burn, to another's credit: proven as a payment is.
		let beneficiary = Beneficiary::read("@shop").unwrap();
		let burned = payer
			.burn(50, "a bond", beneficiary, Fee::Total(3))
			.unwrap();
		let burn_row = payer.rows().last().unwrap().number;
		assert_eq!(payer.note(burn_row), Some(&b"a bond"[..]));
		grow(&mut chain, &[8; 32], 0, vec![burned]);
		payer.follow(&chain);
		let proof = &payer.payments()[&burn_row].proof;
		let header = chain.header(&chain.at(3).unwrap()).unwrap();
		assert_eq!(proof.check(&header.before, &header.statement), Ok(()));
		assert!(matches!(proof.claim, Claim::Burn(_)));
		// A payment whose output is spent before the payer comes to it:
		// not proven of the chain as it is, but of it as it was.
		let slate = payer.begin(600, Fee::Total(5), b"", b"").unwrap();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		let row = payer.rows().last().unwrap().number;
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		paid.follow(&chain);
		let spent = paid.pay(&[9; 32], 1000, Fee::Total(5)).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![spent]);
		payer.follow(&chain);
		assert!(!payer.payments()[&row].proven);
		assert_eq!(payer.unproven(), [4]);
		let (outputs, names) = chain.view_at(&chain.at(4).unwrap()).unwrap();
		assert!(payer.prove(4, &outputs, &names));
		let proof = &payer.payments()[&row].proof;
		let header = chain.header(&chain.at(4).unwrap()).unwrap();
		assert_eq!(proof.check(&header.before, &header.statement), Ok(()));
		assert!(payer.unproven().is_empty());
		// Paid as a name: signed for if it is the wallet's own, by the
		// chain; and as a name under a name, with its certificate, if the
		// wallet holds one signed by whom the name stands for. Else the
		// answer says no name, and the payer finishes it all the same.
		for _ in 0..3 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let id = paid.online_id();
		let shop = Name::new("shop").unwrap();
		let ours = |name: &Name| (*name == shop).then_some(id);
		let named = payer.begin(10, Fee::Total(1), b"", b"@shop").unwrap();
		let answer = paid.answer(&named, &ours, 0).unwrap();
		assert_eq!((&answer.name[..], answer.bundle.len()), (&b"@shop"[..], 0));
		assert!(payer.finish(&answer, Some(id)).is_ok());
		let row = payer.rows().last().unwrap().number;
		let Claim::Payment { name, .. } = &payer.payments()[&row].proof.claim else {
			panic!("a payment");
		};
		assert_eq!(name, b"@shop");
		let other = payer.begin(10, Fee::Total(1), b"", b"@shop").unwrap();
		let answer = paid.answer(&other, &|_: &Name| Some([9; 32]), 0).unwrap();
		assert!(answer.name.is_empty());
		assert!(payer.finish(&answer, Some(id)).is_ok());
		// A name under it, whose certificate is held.
		let owner = crate::slhdsa::keygen(&[4; 32]);
		let by = crate::sealed::id_of(owner.public_key());
		let label = Name::new("pay").unwrap();
		let now = 1_000_000;
		let cert = crate::subname::certify(&owner, (&label, &shop), &id, (1, now + 60));
		let held = Held {
			seq: 1,
			expires: now + 60,
			cert: cert.clone(),
		};
		assert!(paid.hold_name(crate::subname::point(&label, &shop), held, 5));
		let by_owner = |name: &Name| (*name == shop).then_some(by);
		let under = payer.begin(10, Fee::Total(1), b"", b"pay@shop").unwrap();
		let answer = paid.answer(&under, &by_owner, now).unwrap();
		assert_eq!(
			(&answer.name[..], &answer.bundle),
			(&b"pay@shop"[..], &cert)
		);
		// Not once it has run out, nor if the name stands for another.
		let answer = paid.answer(&under, &by_owner, now + 60).unwrap();
		assert!(answer.name.is_empty() && answer.bundle.is_empty());
		let answer = paid.answer(&under, &ours, now).unwrap();
		assert!(answer.name.is_empty());
		// A slate whose name is not the one it was begun to is changed.
		let mut renamed = paid.answer(&under, &ours, now).unwrap();
		renamed.name = b"@other".to_vec();
		assert_eq!(
			payer.finish(&renamed, Some(id)).err(),
			Some(Unable::Changed)
		);
	}

	#[test]
	fn wallet_otherwise() {
		// A slate paid, the amount it was to be, but under another memo
		// than it was answered with: the row says so, and the output is
		// told of as one that a wallet made again from the seed would not
		// find. Swept, it is paid back to the wallet under its own memo,
		// and found again from the seed.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		grow_own(&mut chain, &mut payer, Vec::new());
		grow_own(&mut chain, &mut paid, Vec::new());
		payer.follow(&chain);
		paid.follow(&chain);
		let slate = payer.begin(COIN, Fee::Total(5), b"", b"").unwrap();
		let mut answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		// (The payer's own wallet would not sign this: its receipt does not
		// hold. One that pays otherwise does so by its own means.)
		answer.memo[0] ^= 1;
		assert_eq!(payer.finish(&answer, None).err(), Some(Unable::Receipt));
		let to = Output {
			key: answer.to.unwrap(),
			amount: COIN,
			memo: answer.memo,
		};
		let signing = Signing::of(Kind::Sent, COIN);
		let other = payer
			.spend(vec![to], Vec::new(), Fee::Total(5), signing)
			.unwrap();
		grow(&mut chain, &[8; 32], 0, vec![other]);
		paid.follow(&chain);
		let position = *(paid.outputs.iter())
			.find(|(_, owned)| owned.amount == COIN)
			.unwrap()
			.0;
		assert_eq!(
			paid.take_settled(),
			[
				Settled::Unrecoverable(position, COIN, 3),
				Settled::Otherwise(COIN, 3)
			]
		);
		let row = *paid.rows().last().unwrap();
		assert_eq!(row.stage, Stage::Otherwise(3));
		assert!(!paid.is_recoverable(position));
		let balance = paid.balance();
		assert_eq!(
			(balance.unrecoverable, balance.unrecoverable_outputs),
			(COIN, 1)
		);
		assert_eq!(balance.unverified, 0);
		// A wallet made again from the seed does not find it.
		let mut again = Wallet::new([2; 16]);
		again.scan(&chain);
		assert!(!again.owns(position));
		// What is not to be swept: no output of the wallet's, and one
		// that is found again as it is.
		assert_eq!(
			paid.sweep_output(0, Fee::Total(1)).err(),
			Some(Unable::NotOwned)
		);
		let mined = *paid.outputs.keys().next().unwrap();
		assert!(paid.is_recoverable(mined));
		assert_eq!(
			paid.sweep_output(mined, Fee::Total(1)).err(),
			Some(Unable::Recoverable)
		);
		// Swept: paid back, under the wallet's own memo.
		let swept = paid.sweep_output(position, Fee::Total(4)).unwrap();
		assert_eq!((swept.inputs.len(), swept.outputs.len()), (1, 1));
		assert_eq!(swept.outputs[0].amount, COIN - 4);
		grow(&mut chain, &[8; 32], 0, vec![swept]);
		paid.follow(&chain);
		let balance = paid.balance();
		assert_eq!(
			(balance.unrecoverable, balance.unrecoverable_outputs),
			(0, 0)
		);
		let mut again = Wallet::new([2; 16]);
		again.scan(&chain);
		assert_eq!(again.balance().spendable, paid.balance().spendable);
	}

	#[test]
	fn wallet_all() {
		// All that can be spent, less the fee, in one output: of the keys
		// that hold the most first, so many inputs at the most.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		assert_eq!(payer.all(Fee::Total(10)).err(), Some(Unable::Short(0)));
		for _ in 0..3 {
			grow_own(&mut chain, &mut payer, Vec::new());
		}
		payer.follow(&chain);
		let have = payer.balance().spendable;
		let all = |wallet: &Wallet, fee: Fee| wallet.all(fee).map(|all| (all.paid, all.fee));
		assert_eq!(all(&payer, Fee::Total(10)), Ok((have - 10, 10)));
		let (amount, fee) = all(&payer, Fee::PerUnit(2)).unwrap();
		assert_eq!(amount + fee, have);
		let slate = payer.begin(amount, Fee::Total(fee), b"", b"").unwrap();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		assert_eq!((payment.inputs.len(), payment.outputs.len()), (3, 1));
		assert_eq!((payment.outputs[0].amount, payment.fee()), (amount, fee));
		// No more inputs than so many: the rest are left.
		let mut many = Wallet::new([3; 16]);
		many.follow(&chain);
		for _ in 0..most_inputs() + 2 {
			grow_own(&mut chain, &mut many, Vec::new());
			many.follow(&chain);
		}
		let each = subsidy(chain.height());
		let (amount, fee) = all(&many, Fee::Total(0)).unwrap();
		assert_eq!((amount, fee), (each * most_inputs() as u64, 0));
		// And what is left is said.
		let left = many.all(Fee::Total(0)).unwrap();
		assert_eq!(
			(left.inputs, left.left, left.left_amount),
			(most_inputs(), 2, 2 * each)
		);
		// A payment of a set amount of more than that is refused, as of
		// more bytes than the nodes pass on: it is said so.
		let more = each * (most_inputs() as u64 + 1);
		assert_eq!(
			many.pay(&[9; 32], more, Fee::Total(0)).err(),
			Some(Unable::Large(most_inputs() + 1))
		);
		// And one of all that fits is had, and is within those bytes.
		let made = many.pay(&[9; 32], amount, Fee::Total(0)).unwrap();
		assert_eq!(made.inputs.len(), most_inputs());
		assert!(crate::body::encode(std::slice::from_ref(&made)).len() <= MOST_BYTES);
	}

	/// The key that `wallet` is paid to now, with its memo: paid by
	/// `blocks` blocks one after another, each an output of its own.
	fn grow_one_key(chain: &mut Chain, wallet: &mut Wallet, blocks: usize) {
		let to = wallet.address();
		let memo = wallet.memo_of(wallet.key_of(&to).unwrap());
		for _ in 0..blocks {
			grow_paid(chain, (to, memo), Vec::new());
		}
		wallet.follow(chain);
	}

	#[test]
	fn wallet_all_takes_what_there_is_room_for_of_a_key_of_too_many() {
		// A key whose outputs are more than one transaction that the nodes
		// pass on has room for ([`MOST_BYTES`]), which holds the most: as
		// many of them as there is room for are paid, and the rest, and
		// the keys that there is no room for after them, are left out,
		// and said. What then finishes the payment spends those same.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		grow_one_key(&mut chain, &mut payer, most_inputs() + 1);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let each = subsidy(chain.height());
		let all = payer.all(Fee::Total(10)).unwrap();
		let most = most_inputs() as u64;
		assert_eq!(
			(all.paid, all.inputs, all.left, all.left_amount),
			(most * each - 10, most_inputs(), 3, 3 * each)
		);
		let slate = payer
			.begin(all.paid, Fee::Total(all.fee), b"", b"")
			.unwrap();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		assert_eq!(
			(payment.inputs.len(), payment.outputs.len()),
			(most_inputs(), 1)
		);
		// A payment of a set amount spends of the key of many no more of
		// its outputs than it needs: one, where one is enough.
		let mut other = Wallet::new([3; 16]);
		other.follow(&chain);
		grow_one_key(&mut chain, &mut other, most_inputs() + 1);
		grow_own(&mut chain, &mut other, Vec::new());
		other.follow(&chain);
		let made = other.pay(&[9; 32], each / 2, Fee::Total(10)).unwrap();
		assert_eq!(made.inputs.len(), 1);
		// And one of more inputs than a transaction has room for (all of
		// that key's, with the fee) is refused, and it is said why, and
		// not that there is too little.
		let refused = other.pay(&[9; 32], each * most, Fee::Total(10));
		assert!(
			matches!(refused, Err(Unable::Large(_))),
			"{:?}",
			refused.err()
		);
	}

	#[test]
	fn wallet_spends_a_key_that_another_paid_many_small_outputs() {
		// A wallet that was paid, by a slate that it answered: whoever
		// reads the block knows the key and its memo. Another then pays
		// that key, in one transaction, as many outputs of the least
		// amount as one transaction has room for inputs: which the pool
		// takes, and which costs little. The key then holds one output
		// more than one transaction spends. The wallet is still to spend
		// what it was paid: it is not for another to keep it from that, by
		// paying it more.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let amount = subsidy(1) / 2;
		let slate = payer.begin(amount, Fee::Total(10), b"", b"").unwrap();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		let to = *(payment.outputs.iter())
			.find(|output| Some(output.key) == answer.to)
			.unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		payer.follow(&chain);
		paid.follow(&chain);
		assert_eq!(paid.balance().spendable, amount);
		// The small ones: to the same key, under the same memo, as the
		// block has them.
		let small = DUST * most_inputs() as u64;
		let outputs = vec![Output { amount: DUST, ..to }; most_inputs()];
		let fee = Fee::PerUnit(crate::pool::MIN_FEE_PER_UNIT);
		let crowd = payer
			.spend(outputs, Vec::new(), fee, Signing::of(Kind::Sent, small))
			.unwrap();
		assert!(pooled(&chain, &crowd));
		let cost = small + crowd.fee();
		assert!(cost < COIN / 100);
		grow(&mut chain, &[8; 32], 1, vec![crowd]);
		paid.follow(&chain);
		// What it was paid at first is the wallet's to spend still, as it
		// says: and half of it is paid on, in a transaction that the nodes
		// pass on.
		assert!(paid.balance().spendable >= amount);
		let made = paid.pay(&[9; 32], amount / 2, fee);
		assert!(
			made.is_ok(),
			"a wallet whose key another paid {} small outputs, for {} base units in all, spends \
			 nothing of what it holds: {:?} (and of all that it holds: {:?})",
			most_inputs(),
			cost,
			made.as_ref().err(),
			paid.all(fee).err()
		);
		let made = made.unwrap();
		assert!(crate::body::encode(std::slice::from_ref(&made)).len() <= MOST_BYTES);
		assert!(pooled(&chain, &made));
	}

	/// A pool that takes `transaction`, as the next block of `chain`
	/// would hold it: whether it does.
	fn pooled(chain: &Chain, transaction: &Transaction) -> bool {
		let mut pool = crate::pool::Pool::new();
		let state = (chain.outputs(), chain.names());
		pool.take(transaction.clone(), state, chain.height() + 1, 0)
			.is_ok()
	}

	#[test]
	fn wallet_pays_all_of_a_key_that_another_paid_many_small_outputs() {
		// The same wallet, paid by a slate, and its key then paid as many
		// small outputs as one transaction has room for inputs: it is to
		// gather all that it holds, as a miner or an exchange does, by
		// paying it to itself. What says how much that is goes through the
		// keys by itself, and not as what chooses what a payment spends
		// does: so it is held to the same. What the wallet was paid at
		// first is in what is gathered, and the payment of it is one that
		// the nodes pass on.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let amount = subsidy(1) / 2;
		let slate = payer.begin(amount, Fee::Total(10), b"", b"").unwrap();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		let to = *(payment.outputs.iter())
			.find(|output| Some(output.key) == answer.to)
			.unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		payer.follow(&chain);
		paid.follow(&chain);
		let position = *(paid.outputs.iter())
			.find(|(_, owned)| owned.amount == amount)
			.unwrap()
			.0;
		let small = DUST * most_inputs() as u64;
		let outputs = vec![Output { amount: DUST, ..to }; most_inputs()];
		let fee = Fee::PerUnit(crate::pool::MIN_FEE_PER_UNIT);
		let crowd = payer
			.spend(outputs, Vec::new(), fee, Signing::of(Kind::Sent, small))
			.unwrap();
		assert!(pooled(&chain, &crowd));
		grow(&mut chain, &[8; 32], 1, vec![crowd]);
		paid.follow(&chain);
		// All that it holds: of which what it was paid at first is the
		// most by far.
		let all = paid.all(fee);
		assert!(
			all.as_ref().is_ok_and(|all| all.paid + all.fee >= amount),
			"a wallet whose key another paid {} small outputs gathers nothing of the {} that it was \
			 paid: {:?}",
			most_inputs(),
			amount,
			all
		);
		let all = all.unwrap();
		// And the payment of it to itself is made, of that amount and that
		// fee: it spends what the wallet was paid, and the nodes pass it
		// on.
		let gathered = paid.pay_own(all.paid, Fee::Total(all.fee));
		assert!(
			gathered.is_ok(),
			"what was said to be all that can be paid is not paid: {:?}",
			gathered.as_ref().err()
		);
		let gathered = gathered.unwrap();
		assert!(gathered.spends().any(|spent| spent == position));
		assert!(crate::body::encode(std::slice::from_ref(&gathered)).len() <= MOST_BYTES);
		assert!(pooled(&chain, &gathered));
	}

	#[test]
	fn wallet_sweeps_a_key_that_another_paid_many_small_outputs() {
		// A wallet paid to its key by one that knew the key and no memo of
		// it, as a payment to a key's hash is made: a wallet made again
		// from the seed would not find it, and the wallet says that it is
		// to be swept. Another then pays that key as many small outputs as
		// one transaction has room for inputs. The sweep takes all else
		// that is unspent of the key with it: one output more than a
		// transaction that the nodes pass on has room for. What the wallet
		// itself says is to be done is not to make a transaction that no
		// node passes on, with what it spends held as sent and a one-time
		// key used for it: the output is swept, or, if that is refused,
		// gathered by a payment of the wallet's to itself, in a transaction
		// that the nodes pass on.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let amount = subsidy(1) / 2;
		let fee = Fee::PerUnit(crate::pool::MIN_FEE_PER_UNIT);
		let to = paid.address();
		let payment = payer.pay(&to, amount, fee).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		payer.follow(&chain);
		paid.follow(&chain);
		let position = *(paid.outputs.iter())
			.find(|(_, owned)| owned.amount == amount)
			.unwrap()
			.0;
		assert!(!paid.is_recoverable(position));
		// The small ones: to the same key, under no memo of the wallet's
		// either.
		let small = Output {
			key: to,
			amount: DUST,
			memo: [0; MEMO],
		};
		let signing = Signing::of(Kind::Sent, DUST * most_inputs() as u64);
		let crowd = payer
			.spend(vec![small; most_inputs()], Vec::new(), fee, signing)
			.unwrap();
		assert!(pooled(&chain, &crowd));
		grow(&mut chain, &[8; 32], 1, vec![crowd]);
		paid.follow(&chain);
		assert!(paid.owns(position) && !paid.is_recoverable(position));
		let made = match paid.sweep_output(position, fee) {
			Ok(swept) => Ok(swept),
			// (Refused: then it is the wallet's to gather otherwise.)
			Err(_) => paid.pay_own(amount / 2, fee),
		};
		assert!(
			made.is_ok(),
			"what a wallet made again from the seed would not find is neither swept nor gathered: \
			 {:?}",
			made.as_ref().err()
		);
		let made = made.unwrap();
		assert!(made.spends().any(|spent| spent == position));
		let bytes = crate::body::encode(std::slice::from_ref(&made)).len();
		assert!(
			bytes <= MOST_BYTES,
			"the sweep of an output whose key another paid {} small outputs is a transaction of {} \
			 inputs and {} bytes, more than the nodes pass on ({}): and what it spends is held as \
			 sent ({} base units)",
			most_inputs(),
			made.inputs.len(),
			bytes,
			MOST_BYTES,
			paid.balance().locked
		);
		assert!(pooled(&chain, &made));
	}

	#[test]
	fn wallet_spends_what_it_was_paid_after_many_outputs_of_one_unit_in_one_transaction() {
		// The payer is the one that would keep the wallet from what it is
		// paid, and mines: it knows the key and its memo by the slate's
		// answer. Its one transaction makes as many outputs of one base
		// unit each to that key as one transaction has room for inputs, and
		// only then the payment: it leaves nothing, and is in a block of
		// its own, which is asked no least amount and no fee. So the small
		// ones lie before what is paid, are in the same block, are of less
		// than any pool takes, and cost a hundred and some base units in
		// all. The wallet is to spend what it was paid all the same: no
		// count of outputs to a key, no order of them, no depth of them
		// and no least amount of the pool's stands for it.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let amount = subsidy(1) / 2;
		let slate = payer.begin(amount, Fee::Total(0), b"", b"").unwrap();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let to = Output {
			key: answer.to.unwrap(),
			amount,
			memo: answer.memo,
		};
		let mut outputs = vec![Output { amount: 1, ..to }; most_inputs()];
		outputs.push(to);
		let cost = most_inputs() as u64;
		let signing = Signing::of(Kind::Sent, amount + cost);
		let payment = payer
			.spend(outputs, Vec::new(), Fee::Total(0), signing)
			.unwrap();
		grow_own(&mut chain, &mut payer, vec![payment]);
		paid.follow(&chain);
		assert_eq!(paid.balance().spendable, amount + cost);
		let fee = Fee::PerUnit(crate::pool::MIN_FEE_PER_UNIT);
		let made = paid.pay(&[9; 32], amount / 2, fee);
		assert!(
			made.is_ok(),
			"a wallet paid {} base units after {} outputs of one base unit each to the same key, in \
			 the one transaction of a block of the payer's own, spends nothing of it: {:?}",
			amount,
			cost,
			made.as_ref().err()
		);
		let made = made.unwrap();
		assert!(crate::body::encode(std::slice::from_ref(&made)).len() <= MOST_BYTES);
		assert!(pooled(&chain, &made));
	}

	#[test]
	fn wallet_pays_itself() {
		// A miner's wallet, paid by block after block, each to a key of its
		// own: it pays all to itself, at once and with no slate, into one
		// output of a key of its own. As many inputs as one transaction
		// that the nodes pass on has room for, which the pool takes; its row
		// is of a payment to itself. Once a block has it, paying all to
		// itself again gathers the rest, with what the first made.
		let mut chain = Chain::new(network());
		let mut miner = Wallet::new([1; 16]);
		miner.follow(&chain);
		for _ in 0..most_inputs() + 3 {
			grow_own(&mut chain, &mut miner, Vec::new());
			miner.follow(&chain);
		}
		let fee = Fee::PerUnit(2 * crate::pool::MIN_FEE_PER_UNIT);
		let all = miner.all(fee).unwrap();
		assert_eq!((all.inputs, all.left), (most_inputs(), 3));
		let gathered = miner.pay_own(all.paid, Fee::Total(all.fee)).unwrap();
		assert_eq!(
			(gathered.inputs.len(), gathered.outputs.len()),
			(most_inputs(), 1)
		);
		assert!(miner.by_hash.contains_key(&gathered.outputs[0].key));
		assert!(crate::body::encode(std::slice::from_ref(&gathered)).len() <= MOST_BYTES);
		assert!(pooled(&chain, &gathered));
		let row = miner.rows().last().copied().unwrap();
		assert_eq!(
			(row.kind, row.amount, row.stage),
			(Kind::Own, all.paid, Stage::Sent)
		);
		assert_eq!(miner.balance().pending, all.paid);
		grow(&mut chain, &[8; 32], 0, vec![gathered.clone()]);
		miner.follow(&chain);
		assert_eq!(
			miner.row_of(row.number).unwrap().stage,
			Stage::Confirmed(chain.height())
		);
		assert_eq!(miner.balance().outputs, 4);
		let again = miner.all(fee).unwrap();
		assert_eq!((again.inputs, again.left), (4, 0));
		let merged = miner.pay_own(again.paid, Fee::Total(again.fee)).unwrap();
		assert_eq!((merged.inputs.len(), merged.outputs.len()), (4, 1));
		assert!(pooled(&chain, &merged));
		grow(&mut chain, &[8; 32], 0, vec![merged]);
		miner.follow(&chain);
		assert_eq!(miner.balance().outputs, 1);
		assert!(!miner.rows().iter().any(|row| row.kind == Kind::Received));
	}

	#[test]
	fn wallet_pays_itself_by_files() {
		// A payment by slate that the wallet began, given back to it as a
		// file and answered by it, as a payment to itself: on the row it
		// was begun on, of a payment to itself, and no row of a payment to
		// it. Finished as any is, the pool takes it, and it gathers the
		// wallet's outputs. The same slate, as it comes over the network,
		// is still refused, as of a payment that the wallet makes.
		let mut chain = Chain::new(network());
		let mut miner = Wallet::new([1; 16]);
		miner.follow(&chain);
		for _ in 0..most_inputs() + 2 {
			grow_own(&mut chain, &mut miner, Vec::new());
			miner.follow(&chain);
		}
		let fee = Fee::PerUnit(2 * crate::pool::MIN_FEE_PER_UNIT);
		let all = miner.all(fee).unwrap();
		let slate = miner
			.begin(all.paid, Fee::Total(all.fee), b"", b"")
			.unwrap();
		let none = |_: &Name| None;
		assert_eq!(
			miner.answer_unsigned(&slate, &none, 0).err(),
			Some(Unable::Paying)
		);
		let (answer, digest) = miner.answer_own(&slate).unwrap();
		let receipt = crate::proofs::Receipt::signed(&miner.identity(), &digest);
		let answer = Slate {
			receipt: Some(receipt),
			..answer
		};
		// Answered again, as when the answer was lost: the same key.
		assert_eq!(miner.answer_own(&slate).unwrap().0.to, answer.to);
		assert_eq!(
			miner.answer_unsigned(&slate, &none, 0).err(),
			Some(Unable::Paying),
			"the wallet's own slate, as it comes over the network, was answered"
		);
		let rows = miner.rows();
		assert_eq!(rows.len(), 1);
		assert_eq!((rows[0].kind, rows[0].stage), (Kind::Own, Stage::Begun));
		assert_eq!(miner.balance().unverified, 0);
		let payment = miner.finish(&answer, None).unwrap();
		assert_eq!(
			(payment.inputs.len(), payment.outputs.len()),
			(most_inputs(), 1)
		);
		assert!(miner.by_hash.contains_key(&payment.outputs[0].key));
		assert!(pooled(&chain, &payment));
		let rows = miner.rows();
		assert_eq!(rows.len(), 1);
		assert_eq!((rows[0].kind, rows[0].stage), (Kind::Own, Stage::Sent));
		assert_eq!(
			miner.answer_unsigned(&slate, &none, 0).err(),
			Some(Unable::Paying)
		);
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		miner.follow(&chain);
		assert_eq!(miner.rows()[0].stage, Stage::Confirmed(chain.height()));
		assert_eq!(miner.balance().outputs, 3);
		assert!(
			miner
				.take_settled()
				.iter()
				.all(|settled| !matches!(settled, Settled::Received(..) | Settled::Otherwise(..)))
		);
	}

	#[test]
	fn wallet_own_slate_answered_as_its_own_only_as_begun() {
		// A slate of the id of a payment that the wallet began, but not as
		// it began it (of another amount, or another's tag), is not
		// answered as a payment to itself. One that the wallet did not
		// begin is not either.
		let mut chain = Chain::new(network());
		let (mut payer, mut other) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		other.follow(&chain);
		grow_own(&mut chain, &mut payer, Vec::new());
		grow_own(&mut chain, &mut other, Vec::new());
		payer.follow(&chain);
		other.follow(&chain);
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		let changed = Slate {
			amount: 800,
			..slate.clone()
		};
		assert_eq!(payer.answer_own(&changed).err(), Some(Unable::Changed));
		let tagged = Slate {
			tag: [3; 32],
			..slate.clone()
		};
		assert_eq!(payer.answer_own(&tagged).err(), Some(Unable::Changed));
		let unknown = Slate {
			id: [9; 16],
			..slate.clone()
		};
		assert_eq!(payer.answer_own(&unknown).err(), Some(Unable::Unknown));
		assert_eq!(payer.rows()[0].kind, Kind::Sent);
		// And of another's slate of that id, as it comes: refused.
		let others = other.begin(700, Fee::Total(5), b"", b"").unwrap();
		let reused = Slate {
			id: slate.id,
			..others
		};
		let none = |_: &Name| None;
		assert_eq!(
			payer.answer_unsigned(&reused, &none, 0).err(),
			Some(Unable::Paying)
		);
	}

	#[test]
	fn wallet_own_slate_received_then_paid_to_another_says_so() {
		// A payee that has the slate that the wallet sent it may give it
		// back, as a file: and the wallet, received of it, takes it as a
		// payment to itself. If the payee's own answer is then finished,
		// the payment goes to the payee: and the row says that it does,
		// and not that it was the wallet's own.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		grow_own(&mut chain, &mut payer, Vec::new());
		payer.follow(&chain);
		paid.follow(&chain);
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		payer.answer_own(&slate).unwrap();
		assert_eq!(payer.rows()[0].kind, Kind::Own);
		let none = |_: &Name| None;
		let answer = paid.answer(&slate, &none, 0).unwrap();
		payer.finish(&answer, None).unwrap();
		let row = payer.rows()[0];
		assert_eq!(
			row.kind,
			Kind::Sent,
			"the payment to another is said to be its own"
		);
		assert_eq!(row.to.map(|to| to.id), Some(paid.online_id()));
	}

	#[test]
	fn wallet_slate_of_more_than_there_is_not_answered() {
		// A slate says what whoever sent it likes. One of more than there
		// will ever be is not answered; and what is told of as to come is
		// summed so that it never wraps.
		let mut wallet = Wallet::new([1; 16]);
		let mut other = Wallet::new([2; 16]);
		let chain = Chain::new(network());
		other.follow(&chain);
		let mut grown = Chain::new(network());
		grow_own(&mut grown, &mut other, Vec::new());
		other.follow(&grown);
		let slate = other.begin(700, Fee::Total(5), b"", b"").unwrap();
		let absurd = Slate {
			amount: u64::MAX,
			..slate
		};
		let none = |_: &Name| None;
		assert_eq!(
			wallet.answer_unsigned(&absurd, &none, 0).err(),
			Some(Unable::Amount)
		);
		wallet.answered.insert(1, (u64::MAX / 2 + 1, 0));
		wallet.answered.insert(2, (u64::MAX / 2 + 1, 0));
		assert_eq!(
			wallet.balance().unverified,
			u64::MAX,
			"what slates said was to come wrapped"
		);
	}

	#[test]
	fn wallet_given_up_not_found_by_another_payment_of_the_same() {
		// A payment given up, which pays a key so much, with no change: and
		// another wallet pays that key the same, which a block has. Reading
		// the chain again, the wallet does not take the other's output for
		// its own payment's: that is given up still, and what it spent is
		// the wallet's to spend.
		let mut chain = Chain::new(network());
		let (mut payer, mut other) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		other.follow(&chain);
		grow_own(&mut chain, &mut payer, Vec::new());
		grow_own(&mut chain, &mut other, Vec::new());
		payer.follow(&chain);
		other.follow(&chain);
		let each = subsidy(1);
		let given_up = payer.pay(&[9; 32], each - 5, Fee::Total(5)).unwrap();
		assert_eq!(given_up.outputs.len(), 1);
		let row = payer.rows().last().unwrap().number;
		payer.release(&given_up.id());
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Cancelled);
		let same = other.pay(&[9; 32], each - 5, Fee::Total(5)).unwrap();
		assert_eq!(same.outputs, given_up.outputs);
		grow(&mut chain, &[8; 32], 0, vec![same]);
		payer.scan(&chain);
		assert_eq!(
			payer.row_of(row).unwrap().stage,
			Stage::Cancelled,
			"a payment given up was taken for one in a block, by another's output of the same"
		);
		assert_eq!(payer.balance().spendable, each);
	}

	#[test]
	fn wallet_given_up_not_found_by_its_landed_payment_again() {
		// A payment given up, and the same paid again of other coins, which
		// a block has: the two make the same output. Reading the chain
		// again, the wallet does not take the one that landed for the one
		// given up.
		let mut chain = Chain::new(network());
		let mut payer = Wallet::new([1; 16]);
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let each = subsidy(1);
		let first = payer.pay(&[9; 32], each - 5, Fee::Total(5)).unwrap();
		let first_row = payer.rows().last().unwrap().number;
		// (Made while the first is sent, so of the other coin.)
		let again = payer.pay(&[9; 32], each - 5, Fee::Total(5)).unwrap();
		assert_eq!(again.outputs, first.outputs);
		assert_ne!(again.id(), first.id());
		payer.release(&first.id());
		grow(&mut chain, &[8; 32], 0, vec![again]);
		payer.follow(&chain);
		payer.scan(&chain);
		assert_eq!(
			payer.row_of(first_row).unwrap().stage,
			Stage::Cancelled,
			"a payment given up was taken for one in a block, by the output of its payment again"
		);
	}

	#[test]
	fn wallet_given_up_found_by_scan_once_its_output_is_spent() {
		// A payment by slate, given up, that a miner puts in a block all
		// the same; and the one paid spends what it was paid. Reading the
		// chain again, the wallet finds it landed: what it spent is spent,
		// and its change is found, made by it alone.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let none = |_: &Name| None;
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		let answer = paid.answer(&slate, &none, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		assert_eq!(payment.outputs.len(), 2, "a payment with change");
		let row = payer.rows().last().unwrap().number;
		payer.release(&payment.id());
		assert_eq!(payer.row_of(row).unwrap().stage, Stage::Cancelled);
		let _ = payer.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![payment.clone()]);
		paid.follow(&chain);
		let onward = paid.pay(&[9; 32], 690, Fee::Total(10)).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![onward]);
		payer.scan(&chain);
		assert_eq!(
			payer.row_of(row).unwrap().stage,
			Stage::Confirmed(3),
			"a payment given up that landed is not found once its output is spent"
		);
		let sent = Settled::Sent(payment.id(), 700, 3);
		assert!(payer.take_settled().contains(&sent));
	}

	#[test]
	fn wallet_given_up_sent_by_once_all_it_made_is_spent() {
		// A payment given up that pays all of a coin, with no change, and
		// lands all the same; and the one paid spends it. Reading the
		// chain again, nothing that it made is found, but what it spent,
		// which was the wallet's, is spent: it is told as in a block of no
		// later than now, and not as given up.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		grow_own(&mut chain, &mut payer, Vec::new());
		payer.follow(&chain);
		paid.follow(&chain);
		let each = subsidy(1);
		let none = |_: &Name| None;
		let slate = payer.begin(each - 5, Fee::Total(5), b"", b"").unwrap();
		let answer = paid.answer(&slate, &none, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		assert_eq!(payment.outputs.len(), 1, "a payment with no change");
		let row = payer.rows().last().unwrap().number;
		payer.release(&payment.id());
		let _ = payer.take_settled();
		grow(&mut chain, &[8; 32], 0, vec![payment.clone()]);
		paid.follow(&chain);
		let onward = paid.pay(&[9; 32], each - 15, Fee::Total(10)).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![onward]);
		payer.scan(&chain);
		let height = chain.height();
		assert_eq!(
			payer.row_of(row).unwrap().stage,
			Stage::By(height),
			"a payment given up that landed is told as not sent"
		);
		let sent = Settled::SentBy(payment.id(), each - 5, height);
		assert!(payer.take_settled().contains(&sent));
		assert_eq!(payer.balance().spendable, 0);
	}

	#[test]
	fn wallet_scanned_rows() {
		// A wallet that goes through none of the blocks that had what it
		// sent and was paid, and reads every output instead, as a node
		// that begins from the chain's proof has it: its rows say what
		// the chain has, each in the block that made what it made. What
		// it sends that no block has is still sent, and not its to spend.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let slate = payer.begin(COIN, Fee::Total(10), b"", b"").unwrap();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		let pending = payer.pay(&[9; 32], COIN, Fee::Total(10)).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		grow(&mut chain, &[8; 32], 0, Vec::new());
		payer.scan(&chain);
		paid.scan(&chain);
		let stages = |wallet: &Wallet| {
			wallet
				.rows()
				.iter()
				.map(|row| row.stage)
				.collect::<Vec<_>>()
		};
		assert_eq!(stages(&payer), [Stage::Confirmed(3), Stage::Sent]);
		assert_eq!(stages(&paid), [Stage::Confirmed(3)]);
		assert_eq!(payer.sent(), [pending.id()]);
		let held = payer
			.outputs()
			.filter(|(_, owned)| owned.state == State::Sent(pending.id()));
		assert_eq!(held.count(), 1);
		assert_eq!(paid.balance().unverified, 0);
		// And told of, as following them would have.
		assert!(
			payer
				.take_settled()
				.iter()
				.any(|settled| matches!(settled, Settled::Sent(_, _, 3)))
		);
		assert!(paid.take_settled().contains(&Settled::Received(COIN, 3)));
		// One all that it made of which is spent since, which block had it
		// is not known: it is in one no later than the last.
		let all = payer.all(Fee::Total(10)).unwrap();
		let (amount, fee) = (all.paid, all.fee);
		let slate = payer.begin(amount, Fee::Total(fee), b"", b"").unwrap();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let everything = payer.finish(&answer, None).unwrap();
		assert_eq!(everything.outputs.len(), 1);
		grow(&mut chain, &[8; 32], 0, vec![everything]);
		paid.follow(&chain);
		let spent = paid.pay(&[9; 32], amount - 1000, Fee::Total(1000)).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![spent]);
		payer.take_settled();
		payer.scan(&chain);
		let last = payer.rows().last().unwrap().stage;
		assert_eq!(last, Stage::By(chain.height()));
		let settled = payer.take_settled();
		assert!(
			settled
				.iter()
				.any(|settled| matches!(settled, Settled::SentBy(..)))
		);
	}

	#[test]
	fn wallet_confirmations() {
		// What is in fewer blocks than it is to be is not spent: it is
		// told of as too new, and how many blocks are to be waited for;
		// and a name is revealed only once its commitment is as deep.
		let mut chain = Chain::new(network());
		let mut wallet = Wallet::new([6; 16]);
		wallet.min_confirmations(3);
		wallet.follow(&chain);
		grow_own(&mut chain, &mut wallet, Vec::new());
		wallet.follow(&chain);
		let given = subsidy(1);
		let young = Balance {
			young: given,
			young_outputs: 1,
			..Balance::default()
		};
		assert_eq!(wallet.balance(), young);
		assert_eq!(wallet.waits(1), 2);
		let paid = wallet.pay(&[9; 32], COIN, Fee::Total(1)).err();
		assert_eq!(paid, Some(Unable::Young(2)));
		grow(&mut chain, &[8; 32], 0, Vec::new());
		wallet.follow(&chain);
		assert_eq!(
			wallet.pay(&[9; 32], COIN, Fee::Total(1)).err(),
			Some(Unable::Young(1))
		);
		grow(&mut chain, &[8; 32], 0, Vec::new());
		wallet.follow(&chain);
		assert_eq!((wallet.confirmations(1), wallet.waits(1)), (3, 0));
		assert_eq!(wallet.balance().spendable, given);
		assert!(wallet.pay(&[9; 32], COIN, Fee::Total(1)).is_ok());
		// More than there is, young or not: too little.
		let mut other = Wallet::new([7; 16]);
		other.min_confirmations(0);
		assert_eq!(other.min_confirmations, 1);
		assert_eq!(
			other.pay(&[9; 32], COIN, Fee::Total(1)).err(),
			Some(Unable::Short(0))
		);
	}

	#[test]
	fn wallet_subnames() {
		// The names under names that the wallet gave, and the certificates
		// of those that it holds: kept, a later certificate in the place
		// of an earlier, and no more held than it may hold.
		let mut wallet = Wallet::new([5; 16]);
		let (pay, shop) = (Name::new("pay").unwrap(), Name::new("shop").unwrap());
		let given = super::Given {
			label: pay,
			name: shop,
			holder: [7; 32],
			seq: 3,
			expires: 900,
			given: false,
		};
		wallet.give_name([1; 32], given).unwrap();
		let again = super::Given {
			given: true,
			..given
		};
		wallet.give_name([1; 32], again).unwrap();
		assert_eq!(wallet.given_names()[&[1; 32]], again);
		let held = |seq: u64| super::Held {
			seq,
			expires: 800,
			cert: vec![seq as u8; 10],
		};
		assert!(wallet.hold_name([2; 32], held(5), 2));
		assert!(!wallet.hold_name([2; 32], held(5), 2));
		assert!(wallet.hold_name([2; 32], held(6), 2));
		assert!(wallet.hold_name([3; 32], held(1), 2));
		assert!(!wallet.hold_name([4; 32], held(1), 2));
		assert_eq!(wallet.held_names()[&[2; 32]], held(6));
		// No more than so many under one name.
		let under = |name: u8, seq: u64| {
			let mut cert = vec![0; crate::subname::CERT_LEN];
			cert[crate::subname::UNDER].fill(name);
			super::Held {
				seq,
				expires: 800,
				cert,
			}
		};
		let mut many = Wallet::new([2; 16]);
		for at in 0..crate::subname::EACH_NAME as u8 {
			assert!(many.hold_name([10 + at; 32], under(1, 1), 10));
		}
		assert!(!many.hold_name([20; 32], under(1, 1), 10));
		assert!(many.hold_name([20; 32], under(2, 1), 10));
		assert!(many.hold_name([10; 32], under(1, 2), 10));
		let read = Wallet::from_records(&wallet.records()).unwrap();
		assert_eq!(read.given_names(), wallet.given_names());
		assert_eq!(read.held_names(), wallet.held_names());
		// Given no more, and held no more.
		assert_eq!(wallet.stop_giving(&[1; 32]), Some(again));
		assert!(wallet.let_go_name(&[2; 32]) && !wallet.let_go_name(&[2; 32]));
		assert_eq!(
			(wallet.given_names().len(), wallet.held_names().len()),
			(0, 1)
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
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		paid.follow(&chain);
		grow_own(&mut chain, &mut payer, Vec::new());
		payer.follow(&chain);
		paid.follow(&chain);
		let given = subsidy(1);
		let slate = payer.begin(700, Fee::Total(7), b"", b"").unwrap();
		let answered = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let unverified = Balance {
			unverified: 700,
			..Balance::default()
		};
		assert_eq!(paid.balance(), unverified);
		let payment = payer.finish(&answered, None).unwrap();
		let balance = payer.balance();
		let coming = (balance.spendable, balance.pending, balance.locked);
		assert_eq!(coming, (0, given - 707, given));
		// Kept: a wallet read from what it keeps has the same.
		let read = Wallet::from_records(&payer.records()).unwrap();
		assert_eq!(read.balance(), payer.balance());
		let read = Wallet::from_records(&paid.records()).unwrap();
		assert_eq!(read.balance(), paid.balance());
		// Whom it was to, as its row says: kept as the rest is.
		let to = super::Payee {
			id: [9; 32],
			name: Name::new("bob"),
			label: Name::new("pay"),
		};
		payer.paying(&slate.id, to);
		let row = payer
			.rows()
			.into_iter()
			.find(|row| row.slate == Some(slate.id));
		assert_eq!(row.and_then(|row| row.to), Some(to));
		let read = Wallet::from_records(&payer.records()).unwrap();
		assert_eq!(read.rows(), payer.rows());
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
		let slate = payer.begin(5, Fee::Total(0), b"", b"").unwrap();
		let answered = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let dropped = payer.finish(&answered, None).unwrap();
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
		let (wallet, made) = Wallet::open_with(&path, &[0; 32], &mut ask).unwrap();
		assert_eq!(asked, [Ask::New]);
		let words = made.unwrap();
		let entropy = phrase::entropy(&words).unwrap();
		assert!(wallet.locked());
		assert_eq!(wallet.seed, super::seed_of(&entropy, &[0; 32]));
		// (The store is read with the wallet let go: where the system
		// holds a lock on a file to all, as Windows does, it is not read
		// while the wallet has it.)
		let (seed, keys) = (wallet.seed, wallet.keys.clone());
		drop(wallet);
		let bytes = fs::read(&path).unwrap();
		for secret in [&entropy[..], &seed[..]] {
			assert!(!bytes.windows(secret.len()).any(|window| window == secret));
		}
		// Opened again: with the password, and not with another or none.
		let wrong = Wallet::open_with(&path, &[0; 32], &mut |_| Ok(String::from("wrong")));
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
		let (read, made) = Wallet::open_with(&path, &[0; 32], &mut ask).unwrap();
		assert_eq!((asked, made), (vec![Ask::Unlock], None));
		assert_eq!((read.seed, read.keys.clone()), (seed, keys));
		// The phrase, with the password.
		let told = read.phrase("wrong").err().map(|err| err.code());
		assert_eq!(told, Some(Code::WalletPassword));
		assert_eq!(read.phrase("correct horse").unwrap(), words);
		// The password changed, and then taken away: with the one it has.
		let mut read = read;
		let changed = read
			.set_password("wrong", "new")
			.err()
			.map(|err| err.code());
		assert_eq!(changed, Some(Code::WalletPassword));
		read.set_password("correct horse", "new").unwrap();
		drop(read);
		let (mut read, _) =
			Wallet::open_with(&path, &[0; 32], &mut |_| Ok(String::from("new"))).unwrap();
		read.set_password("new", "").unwrap();
		assert!(!read.locked());
		drop(read);
		let open = Wallet::open(&path).unwrap();
		assert_eq!((open.seed, open.phrase("").unwrap()), (seed, words));
	}

	#[test]
	fn wallet_password_set_leaves_no_old_secret() {
		// A wallet made with no password, and then given one: the file
		// has the entropy of its phrase no more, in any record of it,
		// whether the one in force or one that was. Who has the file and
		// not the password has not the wallet.
		let dir = scratch("wallet_password_set_leaves_no_old_secret");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("wallet");
		let (mut wallet, made) =
			Wallet::open_with(&path, &[0; 32], &mut |_| Ok(String::new())).unwrap();
		let entropy = phrase::entropy(&made.unwrap()).unwrap();
		assert!(!wallet.locked());
		wallet.set_password("", "correct horse").unwrap();
		assert!(wallet.locked());
		drop(wallet);
		// Locked now: not opened without the password.
		let none = Wallet::open(&path);
		assert_eq!(none.err().map(|err| err.code()), Some(Code::WalletPassword));
		// And the secret as it was, [0, entropy], is not in the file.
		let bytes = fs::read(&path).unwrap();
		let was = [&[0][..], &entropy[..]].concat();
		assert!(
			!bytes
				.windows(entropy.len())
				.any(|window| window == &entropy[..]),
			"the entropy of the phrase is in the file still, as it was without a password \
			 (the old secret record [0, entropy] is there: {})",
			bytes.windows(was.len()).any(|window| window == &was[..])
		);
	}

	#[test]
	fn wallet_password_changed_leaves_no_weaker_seal() {
		// A wallet whose password is changed, from a weak one to a
		// strong: the file has the secret as the weak one locked it no
		// more. Else who has the file guesses at the weak one, and has
		// the wallet, as if it had never been changed.
		let dir = scratch("wallet_password_changed_leaves_no_weaker_seal");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("wallet");
		let (mut wallet, _) =
			Wallet::open_with(&path, &[0; 32], &mut |_| Ok(String::from("1234"))).unwrap();
		let weak = wallet.secret.clone();
		assert!(super::locked(&weak));
		wallet
			.set_password("1234", "correct horse battery staple")
			.unwrap();
		assert_ne!(wallet.secret, weak);
		drop(wallet);
		let bytes = fs::read(&path).unwrap();
		assert!(
			!bytes.windows(weak.len()).any(|window| window == &weak[..]),
			"the secret as the old, weak password locked it is in the file still"
		);
	}

	#[test]
	fn wallet_password_set_not_undone_by_the_meta_before() {
		// A wallet made with no password, and then given one: the store
		// keeps two metas, the one in force and the one before it. Where
		// the later is spoilt, the earlier is read: and that must not be
		// the wallet as it was with no password, whole and open to all
		// that have the file, whose last commit was the password.
		let dir = scratch("wallet_password_set_not_undone_by_the_meta_before");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("wallet");
		let (mut wallet, made) =
			Wallet::open_with(&path, &[0; 32], &mut |_| Ok(String::new())).unwrap();
		let words = made.unwrap();
		wallet.set_password("", "correct horse").unwrap();
		drop(wallet);
		let file = fs::read(&path).unwrap();
		// Each meta spoilt in its turn, by one byte of its checksum.
		for at in [0usize, 4096] {
			let mut bytes = file.clone();
			bytes[at + 127] ^= 1;
			fs::write(&path, &bytes).unwrap();
			if let Ok(open) = Wallet::open(&path) {
				assert!(
					open.locked(),
					"with the meta at {} spoilt, the wallet is opened with no password",
					at
				);
				assert!(
					open.phrase("").is_err(),
					"with the meta at {} spoilt, the phrase is told with no password: {}",
					at,
					open.phrase("").unwrap() == words
				);
			}
		}
	}

	#[test]
	fn wallet_password_set_where_the_file_cannot_be_had_again() {
		// A wallet given a password, whose new store cannot take the
		// place of its file, nor the file be opened again: it is kept
		// nowhere for now, and says so each time it is to be kept, and
		// does not say that it is kept when it is not. Once the file can
		// be opened again, it is kept there, as it was.
		let dir = scratch("wallet_password_set_where_the_file_cannot_be_had_again");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("wallet");
		let (mut wallet, _) =
			Wallet::open_with(&path, &[0; 32], &mut |_| Ok(String::new())).unwrap();
		// (Where it is kept is, as it were, a directory now: nothing is
		// renamed over it, nor opened as a store.)
		let blocked = dir.join("blocked");
		fs::create_dir_all(&blocked).unwrap();
		fs::write(blocked.join("in"), b"x").unwrap();
		wallet.kept.as_mut().unwrap().path = blocked;
		assert!(wallet.set_password("", "correct horse").is_err());
		assert!(!wallet.locked());
		wallet.dropped += 1;
		assert!(
			wallet.save().is_err(),
			"the wallet's store is let go of and not had again, and saving says nothing"
		);
		// Had again: and what was not kept is kept now.
		wallet.kept.as_mut().unwrap().path = path.clone();
		wallet.save().unwrap();
		assert!(wallet.kept());
		drop(wallet);
		assert!(!Wallet::open(&path).unwrap().locked());
	}

	#[cfg(unix)]
	#[test]
	fn wallet_password_set_through_a_link() {
		// A wallet whose file is reached by a symbolic link, as one that
		// is kept on another volume is: given a password, it is the file
		// that the link is to that is made anew, and the link stays. Else
		// the old secret stays in that file, and the wallet leaves the
		// volume that it was put on.
		let dir = scratch("wallet_password_set_through_a_link");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(dir.join("volume")).unwrap();
		let real = dir.join("volume").join("wallet");
		let (wallet, made) =
			Wallet::open_with(&real, &[0; 32], &mut |_| Ok(String::new())).unwrap();
		let entropy = phrase::entropy(&made.unwrap()).unwrap();
		drop(wallet);
		let link = dir.join("wallet");
		std::os::unix::fs::symlink(&real, &link).unwrap();
		let mut wallet = Wallet::open(&link).unwrap();
		wallet.set_password("", "correct horse").unwrap();
		drop(wallet);
		let linked = fs::symlink_metadata(&link).unwrap();
		assert!(linked.file_type().is_symlink(), "the link is a file now");
		let bytes = fs::read(&real).unwrap();
		assert!(
			!bytes
				.windows(entropy.len())
				.any(|window| window == &entropy[..]),
			"the file that the link is to has the entropy of the phrase still"
		);
		let none = Wallet::open(&link);
		assert_eq!(none.err().map(|err| err.code()), Some(Code::WalletPassword));
		assert!(!dir.join("volume").join("wallet.new").exists());
		assert!(!dir.join("wallet.new").exists());
	}

	#[test]
	fn wallet_secret_kinds() {
		// A secret is locked under a key that scrypt makes, at the cost
		// that is kept with it: and opened with the password alone.
		use crate::aead;
		use crate::error::Error;
		let entropy = [7; phrase::ENTROPY_BYTES];
		let sealed = super::seal_secret(&entropy, "horse").unwrap();
		assert_eq!(sealed[..4], [2, 4, 1, 1]);
		assert_eq!(sealed.len(), 4 + 16 + aead::NONCE_LEN + entropy.len() + 16);
		assert!(super::locked(&sealed));
		assert_eq!(super::open_secret(&sealed, "horse").unwrap(), entropy);
		let code = |opened: Result<super::Entropy, Error>| opened.err().map(|err| err.code());
		assert_eq!(
			code(super::open_secret(&sealed, "house")),
			Some(Code::WalletPassword)
		);
		// The cost is what the seal is of besides: another is another
		// key, and is not what was sealed.
		let mut other = sealed.clone();
		other[1] = 5;
		assert_eq!(
			code(super::open_secret(&other, "horse")),
			Some(Code::WalletPassword)
		);
		// One that says a cost that no wallet has is none, and is not
		// opened at that cost: more than a gibibyte held, too many times
		// over, or nothing.
		for (at, to) in [(1, 23), (1, 0), (2, 0), (3, 0), (3, 5), (1, 200)] {
			let mut other = sealed.clone();
			other[at] = to;
			assert_eq!(
				code(super::open_secret(&other, "horse")),
				Some(Code::WalletCorrupt),
				"byte {} of {}",
				at,
				to
			);
		}
		// One locked as wallets were before is opened still: and not if
		// it says that its password was hashed more than any was.
		let (salt, nonce) = ([3; 16], [5; aead::NONCE_LEN]);
		let was = |rounds: u32| {
			let mut out = vec![1];
			out.extend(rounds.to_le_bytes());
			out.extend(salt);
			out.extend(nonce);
			let key = super::hashed_key("horse", &salt, rounds.min(64));
			let sealed = aead::seal(&key, &nonce, &out, &entropy);
			out.extend(sealed);
			out
		};
		assert!(super::locked(&was(16)));
		assert_eq!(super::open_secret(&was(16), "horse").unwrap(), entropy);
		assert_eq!(
			code(super::open_secret(&was(16), "house")),
			Some(Code::WalletPassword)
		);
		assert_eq!(
			code(super::open_secret(&was(u32::MAX), "horse")),
			Some(Code::WalletCorrupt)
		);
		// And with no password, as it is.
		let plain = super::seal_secret(&entropy, "").unwrap();
		assert!(!super::locked(&plain));
		assert_eq!(super::open_secret(&plain, "anything").unwrap(), entropy);
	}

	#[test]
	fn wallet_restored() {
		// A wallet made again from its phrase finds what was paid with
		// the memos of its seed, however many keys were made and never
		// paid between them, and has what the wallet that it was had.
		// What it found signs from the second half of its one-time keys,
		// and the wallet that it was from the first; and what it is paid
		// to next is a key of its own making.
		let dir = scratch("wallet_restored");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let entropy = [9; 16];
		let mut first = Wallet::of_phrase(&entropy, "").unwrap();
		let mut chain = Chain::new(network());
		first.follow(&chain);
		for _ in 0..3 {
			for _ in 0..60 {
				first.mined_to();
			}
			let to = first.mined_to();
			grow_paid(&mut chain, to, Vec::new());
			first.follow(&chain);
		}
		let had = first.balance();
		assert_eq!(had.outputs, 3);
		// Made again: where there is a wallet already, not.
		let path = dir.join("wallet");
		fs::write(&path, b"there").unwrap();
		let there = Wallet::restore(&path, &[0; 32], &entropy, "")
			.err()
			.map(|err| err.code());
		assert_eq!(there, Some(Code::WalletExists));
		fs::remove_file(&path).unwrap();
		let mut again = Wallet::restore(&path, &[0; 32], &entropy, "pass").unwrap();
		assert!(again.locked() && again.restored);
		again.follow(&chain);
		assert_eq!(again.balance(), had);
		// Of another network, the wallet of the phrase has other keys,
		// and none of what the chain has is its own: nor is its file
		// opened by a node of this network, or this one's by a node of
		// that.
		let elsewhere = dir.join("elsewhere");
		let mut other = Wallet::restore(&elsewhere, &[9; 32], &entropy, "pass").unwrap();
		other.follow(&chain);
		assert_eq!(other.balance().outputs, 0);
		assert_ne!(other.seed, again.seed);
		drop(other);
		let mut pass = |_| Ok(String::from("pass"));
		let opened = Wallet::open_with(&elsewhere, &[0; 32], &mut pass);
		assert_eq!(
			opened.err().map(|err| err.code()),
			Some(Code::WalletNetwork)
		);
		let (other, _) = Wallet::open_with(&elsewhere, &[9; 32], &mut pass).unwrap();
		assert_eq!(other.balance().outputs, 0);
		drop(other);
		let found = |wallet: &Wallet, owned: &super::Owned| wallet.keys[owned.key as usize].found;
		assert!(
			again
				.outputs()
				.all(|(_, owned)| found(&again, owned).is_some())
		);
		assert!(
			first
				.outputs()
				.all(|(_, owned)| found(&first, owned).is_none())
		);
		// What it is paid to is of its own making.
		let current = again.current();
		assert_eq!(again.keys[current as usize].found, None);
		// Kept, with what it found again.
		again.save().unwrap();
		let kept = (again.restored, again.keys.clone());
		drop(again);
		let mut again = Wallet::open_with(&path, &[0; 32], &mut |_| Ok(String::from("pass")))
			.unwrap()
			.0;
		assert_eq!((again.restored, again.keys.clone()), kept);
		// It spends: each key that it found again signs with the
		// one-time key of the second half that it drew; the wallet
		// that it was, with the first of the first.
		let paid = again.pay(&[7; 32], subsidy(1) + 1, Fee::Total(0)).unwrap();
		assert_eq!(paid.inputs.len(), 2);
		for input in &paid.inputs {
			let key = &again.keys[again.outputs[&input.position].key as usize];
			let drawn = HALF + u32::from(key.found.unwrap());
			assert_eq!(key.used, 1 << drawn);
		}
		let spent = first.pay(&[7; 32], subsidy(1) + 1, Fee::Total(0)).unwrap();
		for input in &spent.inputs {
			let key = &first.keys[first.outputs[&input.position].key as usize];
			assert_eq!(key.used, 1);
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn wallet_unpaid_room() {
		// The wallet keeps so many payments to it that it answered and was
		// never paid, at the most: the oldest is let go of, its row and
		// the key that it was to be paid to, which is made anew. One of
		// those that is paid after all is found, as any output of the
		// wallet's is.
		let mut chain = Chain::new(network());
		let mut payer = Wallet::new([1; 16]);
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		let mut paid = Wallet::new([2; 16]);
		paid.follow(&chain);
		paid.unpaid_most(2);
		let none = |_: &Name| None;
		let first = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		let answer = paid.answer(&first, &none, 0).unwrap();
		let to = answer.to.unwrap();
		for _ in 0..2 {
			let slate = payer.begin(1, Fee::Total(5), b"", b"").unwrap();
			paid.answer_unsigned(&slate, &none, 0).unwrap();
		}
		let numbers: Vec<u32> = paid.rows().iter().map(|row| row.number).collect();
		assert_eq!(numbers, [2, 3]);
		assert!(!paid.answered_slate(&first.id) && paid.key_of(&to).is_none());
		assert_eq!(paid.answered.len(), 2);
		// Many more: no more rows kept, nor keys made, than so many; and
		// no row has a number that another had.
		let keys = paid.keys.len();
		for _ in 0..20 {
			let slate = payer.begin(1, Fee::Total(5), b"", b"").unwrap();
			paid.answer_unsigned(&slate, &none, 0).unwrap();
		}
		let numbers: Vec<u32> = paid.rows().iter().map(|row| row.number).collect();
		assert_eq!(numbers, [22, 23]);
		assert!(paid.keys.len() <= keys + 1, "{} keys", paid.keys.len());
		let read = Wallet::from_records(&paid.records()).unwrap();
		assert_eq!((read.rows(), read.dropped), (paid.rows(), 21));
		// The first is paid all the same: the wallet has what it was paid.
		let payment = payer.finish(&answer, None).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![payment]);
		paid.follow(&chain);
		assert!(paid.outputs().any(|(_, owned)| owned.amount == 700));
		assert_eq!(
			paid.key_of(&to).map(|key| paid.keys[key as usize].hash),
			Some(to)
		);
	}

	#[test]
	fn wallet_slates_finished_on_the_row_begun() {
		// A payment by slate is finished on the row that it was begun
		// as: not on one of a slate of the same id that the one paid
		// sent the wallet meanwhile, which the wallet answered as
		// money to it.
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		let begun = payer.rows().last().unwrap().number;
		// The one paid, who knows the id, sends a slate of its own of
		// that id, of 1; which the wallet may answer or not (it does not:
		// wallet_slates_of_its_own_payment_not_answered).
		let sly = Slate {
			amount: 1,
			fee: 1,
			..slate.clone()
		};
		let _ = payer.answer(&sly, &|_: &Name| None, 0);
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		payer.finish(&answer, None).unwrap();
		let row = payer.row_of(begun).unwrap();
		assert_eq!(
			(row.kind, row.stage),
			(Kind::Sent, Stage::Sent),
			"the row begun is not that of the payment"
		);
		assert!(
			payer.payment_of(begun).is_some(),
			"the payment is not on the row begun"
		);
	}

	/// A wallet that has begun a payment by slate of 700, and has been
	/// sent, by the one paid, who knows its id, a slate of its own of
	/// that id, of 1 (which the wallet may answer or not): the payer,
	/// the one paid, the slate begun, and its row.
	fn slates_of_one_id() -> (Chain, Wallet, Wallet, Slate, u32) {
		let mut chain = Chain::new(network());
		let (mut payer, mut paid) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		payer.follow(&chain);
		for _ in 0..2 {
			grow_own(&mut chain, &mut payer, Vec::new());
			payer.follow(&chain);
		}
		paid.follow(&chain);
		let slate = payer.begin(700, Fee::Total(5), b"", b"").unwrap();
		let begun = payer.rows().last().unwrap().number;
		(chain, payer, paid, slate, begun)
	}

	/// A slate of `slate`'s id, of 1, as the one paid would send it.
	fn sly_of(slate: &Slate) -> Slate {
		Slate {
			amount: 1,
			fee: 1,
			..slate.clone()
		}
	}

	#[test]
	fn wallet_slates_cancelled_on_the_row_begun() {
		// A payment by slate that is given up is given up on the row that
		// it was begun as: not on one of a slate of the same id that the
		// one paid sent the wallet meanwhile, which waits to be paid.
		let (_chain, mut payer, _paid, slate, begun) = slates_of_one_id();
		let _ = payer.answer(&sly_of(&slate), &|_: &Name| None, 0);
		assert_eq!(payer.cancel(begun, None), Ok(None));
		assert_eq!(
			payer.row_of(begun).unwrap().stage,
			Stage::Cancelled,
			"the row begun is not given up"
		);
		assert_eq!(payer.begun(), 0);
		for row in payer.rows().iter().filter(|row| row.kind == Kind::Received) {
			assert_eq!(
				row.stage,
				Stage::Begun,
				"the row of the slate sent the wallet is given up in its place"
			);
		}
	}

	#[test]
	fn wallet_slates_reopened_on_the_row_begun() {
		// A payment by slate that the pool did not take is begun again
		// on its own row: not on one of a slate of the same id that the
		// one paid sent the wallet after it was finished.
		let (_chain, mut payer, mut paid, slate, begun) = slates_of_one_id();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		let payment = payer.finish(&answer, None).unwrap();
		let _ = payer.answer(&sly_of(&slate), &|_: &Name| None, 0);
		payer.release(&payment.id());
		payer.reopen(&answer);
		let row = payer.row_of(begun).unwrap();
		assert_eq!(
			(row.stage, row.transaction, payer.begun()),
			(Stage::Begun, None, 1),
			"the payment is not begun again on the row begun"
		);
		// And it is finished again as it was.
		payer.finish(&answer, None).unwrap();
		assert_eq!(payer.row_of(begun).unwrap().stage, Stage::Sent);
	}

	#[test]
	fn wallet_slates_answered_by_on_the_row_begun() {
		// Whom a payment by slate online was found to be answered by is
		// written on the row that it was begun as: not on one of a slate
		// of the same id that the one paid sent the wallet meanwhile.
		let (_chain, mut payer, _paid, slate, begun) = slates_of_one_id();
		let payee = super::Payee {
			id: [6; 32],
			name: None,
			label: None,
		};
		payer.paying(&slate.id, payee);
		let _ = payer.answer(&sly_of(&slate), &|_: &Name| None, 0);
		payer.answered_by(&slate.id, [7; 32]);
		assert_eq!(
			payer.row_of(begun).unwrap().to.map(|to| to.id),
			Some([7; 32]),
			"the row begun does not say whom it was answered by"
		);
	}

	#[test]
	fn wallet_slates_finished_say_whom_on_the_row_begun() {
		// A payment by slate passed as a file says, on the row that it
		// was begun as, whom it paid by the answer's receipt: and the
		// row of a slate of the same id that the one paid sent the
		// wallet meanwhile, which is money to the wallet, says no one.
		let (_chain, mut payer, mut paid, slate, begun) = slates_of_one_id();
		let _ = payer.answer(&sly_of(&slate), &|_: &Name| None, 0);
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		payer.finish(&answer, None).unwrap();
		let signer = answer.receipt.as_ref().unwrap().signer();
		assert_eq!(
			payer.row_of(begun).unwrap().to.map(|to| to.id),
			Some(signer),
			"the row begun does not say whom it paid"
		);
		for row in payer.rows().iter().filter(|row| row.kind == Kind::Received) {
			assert_eq!(row.to, None, "a row of money to the wallet says it paid");
		}
	}

	#[test]
	fn wallet_slates_of_its_own_payment_not_answered() {
		// A slate of the id of a payment that the wallet is making, begun
		// or finished, is not answered as money to it: it is the one paid
		// that sends it, to be taken for that payment.
		let (_chain, mut payer, mut paid, slate, _begun) = slates_of_one_id();
		let sly = sly_of(&slate);
		assert!(
			payer.answer(&sly, &|_: &Name| None, 0).is_err(),
			"a slate of the id of a payment begun is answered"
		);
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		payer.finish(&answer, None).unwrap();
		assert!(
			payer.answer(&sly, &|_: &Name| None, 0).is_err(),
			"a slate of the id of a payment finished is answered"
		);
		assert!(payer.rows().iter().all(|row| row.kind != Kind::Received));
	}

	#[test]
	fn wallet_slates_kept() {
		// What is begun is kept with the wallet.
		let dir = scratch("wallet_slates_kept");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("wallet");
		let mut wallet = Wallet::new([4; 16]);
		wallet.keep_in(&path).unwrap();
		let mut chain = Chain::new(network());
		wallet.follow(&chain);
		grow_own(&mut chain, &mut wallet, Vec::new());
		wallet.follow(&chain);
		wallet.save().unwrap();
		// A slate that is begun is in the file: a wallet read from
		// it finishes it, and one that answered holds its key as
		// paid to.
		let slate = wallet.begin(700, Fee::Total(5), b"", b"").unwrap();
		drop(wallet);
		let mut read = Wallet::open(&path).unwrap();
		assert_eq!(read.begun(), 1);
		let mut paid = Wallet::open(&dir.join("paid")).unwrap();
		let key = paid.address();
		let answer = paid.answer(&slate, &|_: &Name| None, 0).unwrap();
		drop(paid);
		assert_ne!(Wallet::open(&dir.join("paid")).unwrap().address(), key);
		assert!(read.finish(&answer, None).is_ok());
		drop(read);
		assert_eq!(Wallet::open(&path).unwrap().begun(), 0);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn wallet_names() {
		// A name, taken by the wallet: committed to, revealed, put
		// under another key, and given to another wallet.
		let mut chain = Chain::new(network());
		let (mut wallet, mut other) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		wallet.follow(&chain);
		for _ in 0..4 {
			grow_own(&mut chain, &mut wallet, Vec::new());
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
		// The current key is given out to own the name, which stands for
		// the wallet's address online; what it pays back is to the next.
		// The commitment's memo, and the record's, are the owner's.
		let (keys, owner) = (wallet.keys(), wallet.address());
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
			(alice, keys - 1, None)
		);
		assert_eq!(wallet.keys[keys - 1].hash, owner);
		let value = wallet.online_id();
		assert_eq!(named.value, value);
		let Op::Commit { memo, .. } = commit.operations[0] else {
			panic!("no commit");
		};
		assert_eq!(memo, wallet.memo_of(keys as u32 - 1));
		assert_eq!(memo_in(&wallet.record(&named).memo), memo);
		assert_eq!(commit.outputs[0].key, wallet.keys[keys].hash);
		assert_ne!(wallet.address(), wallet.keys[keys].hash);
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
		// Nor too soon after it: a name is revealed no sooner than so
		// many blocks after its commitment's.
		assert_eq!(
			wallet.reveal(&alice, Fee::Total(0)).err(),
			Some(Unable::Soon(REVEAL_FROM - 1))
		);
		for _ in 1..REVEAL_FROM {
			grow(&mut chain, &[8; 32], 0, Vec::new());
		}
		wallet.follow(&chain);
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

		// Put under another key of the wallet's, standing for its
		// address still: the key that owned it signs, with a one-time
		// key that is kept as used.
		let next = wallet.address();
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
		let key = wallet.key_of(&next).unwrap();
		assert_eq!(becomes.owner, next);
		assert_eq!(memo_in(&becomes.memo), wallet.memo_of(key));
		assert_eq!(becomes.value, wallet.online_id());
		assert_eq!(wallet.keys[named.key as usize].used, 1);
		assert!(wallet.keys[key as usize].paid);
		grow(&mut chain, &[8; 32], 0, vec![update]);
		wallet.follow(&chain);
		let record = chain.names().record(&alice).unwrap();
		assert_eq!(record.owner, next);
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

		// Given: to a key of another wallet's that it gave out for
		// that, the name standing for what it stood for. That wallet
		// has to do with the name when the block has it, and gives that
		// key out again for nothing.
		let to = other.owner_key().unwrap();
		let give = wallet
			.update(&record, Some(to), None, Fee::Total(0))
			.unwrap();
		grow(&mut chain, &[8; 32], 0, vec![give]);
		wallet.follow(&chain);
		assert!(other.follow(&chain));
		let record = chain.names().record(&alice).unwrap();
		assert_eq!((record.owner, record.value), (to.0, [7; 32]));
		assert_eq!(memo_in(&record.memo), to.1);
		let named: Vec<_> = other.names().map(|named| (named.name, named.key)).collect();
		assert_eq!(named, [(alice, other.key_of(&to.0).unwrap())]);
		assert_ne!(other.owner_key().unwrap(), to);
		// It is the first wallet's no longer.
		assert_eq!(
			wallet.update(&record, None, None, Fee::Total(0)).err(),
			Some(Unable::Unowned)
		);
		assert!(wallet.key_of(&to.0).is_none() && other.key_of(&to.0).is_some());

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
		grow(&mut chain, &to.0, 0, vec![commit]);
		wallet.follow(&chain);
		other.follow(&chain);
		let mut followed: Vec<_> = wallet.names().copied().collect();
		assert_eq!(followed[1].committed, Some((next + 1, chain.height())));
		wallet.scan(&chain);
		// (A commitment that was revealed is in the tree no longer,
		// and lies nowhere.)
		followed[0].committed = None;
		assert_eq!(wallet.names().copied().collect::<Vec<_>>(), followed);
		// A wallet made again from a phrase finds the names that are
		// its own by their records' memos.
		let mut scanned = Wallet::made_again(&[2; 16], &[0; 32], "").unwrap();
		scanned.scan(&chain);
		let names: Vec<Name> = scanned.names().map(|named| named.name).collect();
		assert_eq!(names, [alice]);
		// And a commitment of its own by the commitment's memo: which
		// it reveals once it is told the name, and only that name. (Some
		// blocks on, when it may be.)
		for _ in 1..REVEAL_FROM {
			grow(&mut chain, &[8; 32], 0, Vec::new());
		}
		let mut again = Wallet::made_again(&[1; 16], &[0; 32], "").unwrap();
		again.scan(&chain);
		assert_eq!((again.names().count(), again.unnamed.len()), (0, 1));
		let carol = Name::new("carol").unwrap();
		let fee = Fee::Total(1);
		assert_eq!(again.reveal(&carol, fee).err(), Some(Unable::Unnamed));
		// (Nor that name as standing for the wallet's address, which it
		// was not committed to as: what it was to stand for is told
		// with it.)
		assert_eq!(again.reveal(&bob, fee).err(), Some(Unable::Unnamed));
		let other = again.reveal_as(&bob, Some([5; 32]), fee);
		assert_eq!(other.err(), Some(Unable::Unnamed));
		let reveal = again.reveal_as(&bob, Some([4; 32]), fee).unwrap();
		let Op::Reveal { record, .. } = &reveal.operations[0] else {
			panic!("no reveal");
		};
		assert_eq!((record.name, record.value), (bob, [4; 32]));
		assert!(again.unnamed.is_empty());
		// It is kept, unnamed or not.
		let read = Wallet::from_records(&again.records()).unwrap();
		assert_eq!(read.records(), again.records());
	}

	#[test]
	fn wallet_reveals_its_own_commitment_despite_a_copy_of_it() {
		// A commitment's digest is for all to see once a block has it,
		// and anyone may commit to the same digest again. The wallet's
		// own commitment lies where it lay, and is as deep as it was:
		// the name is revealed from there all the same, and is not put
		// off until the copy is deep enough.
		let mut chain = Chain::new(network());
		let (mut wallet, mut other) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		wallet.follow(&chain);
		other.follow(&chain);
		grow_own(&mut chain, &mut wallet, Vec::new());
		grow_own(&mut chain, &mut other, Vec::new());
		wallet.follow(&chain);
		other.follow(&chain);
		let alice = Name::new("alice").unwrap();
		let commit = wallet.commit(alice, None, Fee::Total(0)).unwrap();
		let Op::Commit { commit: digest, .. } = commit.operations[0] else {
			panic!("no commit");
		};
		// The block that has it, and as many after it as a name is to
		// wait for: it may be revealed, from where it lies.
		let next = chain.outputs().next();
		grow(&mut chain, &[8; 32], 0, vec![commit]);
		let made = chain.height();
		for _ in 1..REVEAL_FROM {
			grow(&mut chain, &[8; 32], 0, Vec::new());
		}
		wallet.follow(&chain);
		other.follow(&chain);
		let named = *wallet.names().next().unwrap();
		assert_eq!(named.committed, Some((next + 1, made)));
		let reveal = wallet.reveal(&alice, Fee::Total(0)).unwrap();
		let Op::Reveal { position, .. } = &reveal.operations[0] else {
			panic!("no reveal");
		};
		assert_eq!(*position, next + 1);
		// (Not sent: the wallet's owner was not there to send it.)
		wallet.release(&reveal.id());
		// Another wallet, that knows the digest and nothing of the name,
		// commits to it too: a block has that, as the chain allows.
		let copy = Op::Commit {
			commit: digest,
			memo: [9; MEMO],
		};
		let signing = Signing::of(Kind::Commit, 0);
		let copy = (other.spend(Vec::new(), vec![copy], Fee::Total(0), signing)).unwrap();
		let copied = chain.outputs().next();
		grow(&mut chain, &[8; 32], 0, vec![copy]);
		assert!(wallet.follow(&chain));
		let lies = |position: u64| chain.outputs().record(position).unwrap().commitment;
		assert_eq!((lies(next + 1), lies(copied + 1)), (digest, digest));
		// The wallet's own is in the chain still, a block deeper: and
		// the name is revealed from it, as it was a block ago.
		let reveal = wallet.reveal(&alice, Fee::Total(0));
		assert_eq!(
			reveal.as_ref().err(),
			None,
			"another's copy of the commitment's digest put the reveal off"
		);
		let reveal = reveal.unwrap();
		let Op::Reveal { position, .. } = &reveal.operations[0] else {
			panic!("no reveal");
		};
		assert_eq!(*position, next + 1);
		// And it is in time by its own block, not by the copy's.
		let named = *wallet.names().next().unwrap();
		assert_eq!(named.until(), Some(made + REVEAL_UNTIL));
	}

	#[test]
	fn wallet_updates_a_name_whose_key_another_paid_as_often_as_it_signs() {
		// The key that owns a name is for all to read, in the name's
		// record, with its memo: and it is a key of the wallet's as any
		// other, so that what another pays to it is the wallet's, and is
		// spent with the rest when the wallet gathers all that it holds, as
		// a miner or an exchange does: by a signature of that key, with a
		// one-time key of the few that it has. The same key is the only one
		// that signs what the name is to become. Another pays it the least
		// amount as many times as it has one-time keys to sign with, each
		// time before the wallet gathers. The name is the wallet's to
		// update all the same: it is not for whoever pays its key to use
		// up what signs for the name.
		let mut chain = Chain::new(network());
		let (mut wallet, mut other) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		wallet.follow(&chain);
		other.follow(&chain);
		grow_own(&mut chain, &mut wallet, Vec::new());
		grow_own(&mut chain, &mut other, Vec::new());
		wallet.follow(&chain);
		let alice = Name::new("alice").unwrap();
		let commit = wallet.commit(alice, None, Fee::Total(0)).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![commit]);
		for _ in 1..REVEAL_FROM {
			grow(&mut chain, &[8; 32], 0, Vec::new());
		}
		wallet.follow(&chain);
		let reveal = wallet.reveal(&alice, Fee::Total(0)).unwrap();
		grow(&mut chain, &[8; 32], 0, vec![reveal]);
		wallet.follow(&chain);
		other.follow(&chain);
		let record = chain.names().record(&alice).unwrap();
		assert!(wallet.key_of(&record.owner).is_some());
		// The small ones: one at a time, to the owner, under the memo that
		// the record has, each in a transaction that the pool takes. After
		// each, the wallet pays all that it holds to itself.
		let fee = Fee::PerUnit(crate::pool::MIN_FEE_PER_UNIT);
		let small = Output {
			key: record.owner,
			amount: DUST,
			memo: memo_in(&record.memo),
		};
		let mut cost = 0;
		for _ in 0..HALF {
			let signing = Signing::of(Kind::Sent, DUST);
			let paid = other.spend(vec![small], Vec::new(), fee, signing).unwrap();
			assert!(pooled(&chain, &paid));
			cost += DUST + paid.fee();
			grow(&mut chain, &[8; 32], 0, vec![paid]);
			wallet.follow(&chain);
			other.follow(&chain);
			let all = wallet.all(fee).unwrap();
			let gathered = wallet.pay_own(all.paid, Fee::Total(all.fee)).unwrap();
			assert!(pooled(&chain, &gathered));
			grow(&mut chain, &[8; 32], 0, vec![gathered]);
			wallet.follow(&chain);
		}
		assert!(cost < COIN / 1000);
		// What the name stands for is said anew: by the key that owns it.
		let update = wallet.update(&record, None, Some([7; 32]), fee);
		assert!(
			update.is_ok(),
			"a name whose owner another paid {} small outputs, one before each gathering of the \
			 wallet's, for {} base units in all, is the wallet's to update or to give no more: {:?}",
			HALF,
			cost,
			update.as_ref().err()
		);
		grow(&mut chain, &[8; 32], 0, vec![update.unwrap()]);
		assert_eq!(chain.names().record(&alice).unwrap().value, [7; 32]);
	}

	/// A chain in which a wallet has committed to the name "alice", as
	/// many blocks ago as a name is to wait for, and no more: with that
	/// wallet, which has gone through them all, and another that has
	/// something to spend. And the commitment's digest and memo, as its
	/// transaction showed them; where it lies; and the height of its
	/// block.
	struct Committed {
		chain: Chain,
		wallet: Wallet,
		other: Wallet,
		digest: Digest,
		memo: [u8; MEMO],
		own: u64,
		made: u32,
	}

	/// Such a chain, made anew.
	fn committed_to_alice() -> Committed {
		let mut chain = Chain::new(network());
		let (mut wallet, mut other) = (Wallet::new([1; 16]), Wallet::new([2; 16]));
		wallet.follow(&chain);
		other.follow(&chain);
		grow_own(&mut chain, &mut wallet, Vec::new());
		grow_own(&mut chain, &mut other, Vec::new());
		wallet.follow(&chain);
		other.follow(&chain);
		let alice = Name::new("alice").unwrap();
		let commit = wallet.commit(alice, None, Fee::Total(0)).unwrap();
		let Op::Commit {
			commit: digest,
			memo,
		} = commit.operations[0]
		else {
			panic!("no commit");
		};
		let next = chain.outputs().next();
		grow(&mut chain, &[8; 32], 0, vec![commit]);
		let made = chain.height();
		for _ in 1..REVEAL_FROM {
			grow(&mut chain, &[8; 32], 0, Vec::new());
		}
		wallet.follow(&chain);
		other.follow(&chain);
		let named = *wallet.names().next().unwrap();
		assert_eq!(named.committed, Some((next + 1, made)));
		assert!(wallet.confirmations(made) >= REVEAL_FROM);
		Committed {
			chain,
			wallet,
			other,
			digest,
			memo,
			own: next + 1,
			made,
		}
	}

	/// `chain` takes a block in which `other` commits to `digest` with
	/// `memo`, knowing nothing of what it is a commitment to: where that
	/// output lies is given.
	fn copied(chain: &mut Chain, other: &mut Wallet, digest: Digest, memo: [u8; MEMO]) -> u64 {
		let copy = Op::Commit {
			commit: digest,
			memo,
		};
		let signing = Signing::of(Kind::Commit, 0);
		let copy = (other.spend(Vec::new(), vec![copy], Fee::Total(0), signing)).unwrap();
		let next = chain.outputs().next();
		grow(chain, &[8; 32], 0, vec![copy]);
		let record = chain.outputs().record(next + 1).unwrap();
		assert_eq!(
			(record.commitment, record.memo, record.amount),
			(digest, memo, 0)
		);
		next + 1
	}

	#[test]
	fn wallet_reveals_its_own_commitment_despite_a_copy_of_its_memo_too() {
		// The memo of a commitment is for all to see as its digest is,
		// and a copy may have both: it is then the same output as the
		// wallet's own, but for where it lies and when it was made. The
		// wallet's own is not to be told from another's by its memo,
		// then: and the name is revealed all the same, from the one that
		// is deep enough, and is not put off until the copy is.
		let Committed {
			mut chain,
			mut wallet,
			mut other,
			digest,
			memo,
			own,
			made,
		} = committed_to_alice();
		let alice = Name::new("alice").unwrap();
		let copy = copied(&mut chain, &mut other, digest, memo);
		assert!(wallet.follow(&chain));
		let lies = |position: u64| {
			let record = chain.outputs().record(position).unwrap();
			(record.commitment, record.memo)
		};
		assert_eq!((lies(own), lies(copy)), ((digest, memo), (digest, memo)));
		let reveal = wallet.reveal(&alice, Fee::Total(0));
		assert_eq!(
			reveal.as_ref().err(),
			None,
			"a copy of the commitment, memo and all, put the reveal off"
		);
		let reveal = reveal.unwrap();
		let Op::Reveal { position, .. } = &reveal.operations[0] else {
			panic!("no reveal");
		};
		assert_eq!(*position, own);
		// And it is in time by its own block, not by the copy's.
		let named = *wallet.names().next().unwrap();
		assert_eq!(named.until(), Some(made + REVEAL_UNTIL));
	}

	#[test]
	fn wallet_read_again_reveals_its_own_commitment_despite_a_copy_of_it() {
		// A wallet that reads every output of the chain again, as one
		// does that cannot go through the blocks it has not seen, finds
		// where its commitment lies: which is where it lay, though a copy
		// of the digest lies after it. The name is revealed from there,
		// and is not put off until the copy is deep enough. (The wallet
		// never went through the copy's block: it is the reading alone
		// that is shown.)
		let Committed {
			mut chain,
			mut wallet,
			mut other,
			digest,
			own,
			made,
			..
		} = committed_to_alice();
		let alice = Name::new("alice").unwrap();
		let copy = copied(&mut chain, &mut other, digest, [9; MEMO]);
		wallet.scan(&chain);
		assert_eq!(wallet.at(), Some((chain.height(), chain.best())));
		let lies = |position: u64| chain.outputs().record(position).unwrap().commitment;
		assert_eq!((lies(own), lies(copy)), (digest, digest));
		let reveal = wallet.reveal(&alice, Fee::Total(0));
		assert_eq!(
			reveal.as_ref().err(),
			None,
			"read again, the wallet took another's copy for its commitment"
		);
		let reveal = reveal.unwrap();
		let Op::Reveal { position, .. } = &reveal.operations[0] else {
			panic!("no reveal");
		};
		assert_eq!(*position, own);
		let named = *wallet.names().next().unwrap();
		assert_eq!(named.until(), Some(made + REVEAL_UNTIL));
	}

	#[test]
	fn wallet_holds_its_commitment_when_the_block_of_a_copy_is_taken_back() {
		// A block has a copy of the commitment's digest, and the chain
		// goes over to a branch that has not that block: the copy is in
		// no block now. The wallet's own commitment is in both branches,
		// where it lay, and was never taken back: the wallet has
		// committed to the name still, and reveals it from there. It
		// does not say that it has committed to nothing, and leave its
		// owner to commit again and pay again.
		let Committed {
			mut chain,
			mut wallet,
			mut other,
			digest,
			own,
			made,
			..
		} = committed_to_alice();
		let alice = Name::new("alice").unwrap();
		let mut side = branch(&chain, chain.height());
		copied(&mut chain, &mut other, digest, [9; MEMO]);
		assert!(wallet.follow(&chain));
		// The other branch, longer by a block, with nothing in it.
		for tag in 1..=2 {
			grow(&mut side, &[8; 32], tag, Vec::new());
		}
		assert!(wallet.follow(&side));
		assert_eq!(wallet.at(), Some((side.height(), side.best())));
		let record = side.outputs().record(own).unwrap();
		assert_eq!((record.commitment, record.made), (digest, made));
		let reveal = wallet.reveal(&alice, Fee::Total(0));
		assert_eq!(
			reveal.as_ref().err(),
			None,
			"a copy's block taken back took the wallet's own commitment with it"
		);
		let reveal = reveal.unwrap();
		let Op::Reveal { position, .. } = &reveal.operations[0] else {
			panic!("no reveal");
		};
		assert_eq!(*position, own);
		let named = *wallet.names().next().unwrap();
		assert_eq!(named.until(), Some(made + REVEAL_UNTIL));
		// And the name is not to be committed to again meanwhile.
		wallet.release(&reveal.id());
		assert_eq!(
			wallet.commit(alice, None, Fee::Total(0)).err(),
			Some(Unable::Committed)
		);
	}

	#[test]
	fn wallet_signs() {
		// The wallet signs under a policy with the keys of its own
		// that a leaf lists: as many as are wanted, each with a
		// one-time key that is kept as used.
		use crate::policy::{Condition, Policy, Shown, Spend};
		use crate::terms::{unsigned, wanted};
		let mut wallet = Wallet::new([1; 16]);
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
		let (mut wallet, mut twin) = (Wallet::new([1; 16]), Wallet::new([1; 16]));
		// The twin goes by the copy: and has the keys that the wallet
		// has made, which it would have made by doing what the wallet
		// does.
		same_keys(&mut twin, &wallet);
		let copied = |twin: &mut Wallet, wallet: &Wallet, chain: &Chain| {
			add_keys(twin, wallet);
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
			grow_own(&mut chain, &mut wallet, Vec::new());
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
		let lost = payment.id();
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
		// (The payment that the lost block had is sent again by the
		// wallet that sent it, of which the twin knows nothing: what it
		// spends is unspent to the twin.)
		let mut unsent = wallet.outputs.clone();
		for owned in unsent.values_mut() {
			if matches!(owned.state, State::Sent(_)) {
				owned.state = State::Unspent;
			}
		}
		assert_eq!((&twin.outputs, &twin.trail), (&unsent, &wallet.trail));
		assert_eq!(twin.at(), Some((6, chain.best())));
		// And every output read: from a copy of no blocks at all.
		let mut scanned = Wallet::new([1; 16]);
		same_keys(&mut scanned, &wallet);
		let found = scanned.scan(&chain.seen(0, &[]));
		let mut direct = Wallet::new([1; 16]);
		same_keys(&mut direct, &wallet);
		assert_eq!(found, direct.scan(&chain));
		assert_eq!(scanned.outputs, direct.outputs);
		assert_eq!(scanned.at(), Some((6, chain.best())));
		// The transactions of the wallet's that are in no block yet: that
		// of the lost block, and another.
		assert_eq!(wallet.sent(), [lost]);
		let payment = wallet.pay(&[9; 32], 5, Fee::Total(0)).unwrap();
		let mut sent = wallet.sent();
		sent.sort();
		let mut both = vec![lost, payment.id()];
		both.sort();
		assert_eq!(sent, both);
	}
}
