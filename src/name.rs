//! Names: what a name is, what it is registered as, and the operations
//! that a transaction has on names, as they are outside any proof.
//!
//! # A name
//!
//! One to thirty-two characters, each a small letter, a digit or `_`
//! ([`Name`]). A name is known to the chain by its hash, and its
//! **place** in the tree of names ([`crate::names`]) is the first 128
//! bits of that.
//!
//! # A record
//!
//! What a name is registered as ([`Record`]): the hash of the key that
//! may change the record, which is its **owner**; a **value**, which
//! is for whoever looks the name up (the hash of what the owner is
//! paid to, say); and thirty-two bytes more that are the owner's to
//! fill and mean nothing to the chain. The tree's leaf for a name is
//! the hash of its record, which is of the name's hash too.
//!
//! # The operations
//!
//! A name is taken in two steps, so that nobody who sees it being
//! taken can take it first.
//!
//! - **Commit** gives the hash of a salt and of the record that the
//!   name is to have, which is of its name, its owner and what it
//!   stands for ([`commit`]). It is made an output of no
//!   amount, at the next position, with twenty bytes as any output
//!   has. Nobody is paid by it, and nothing but the two operations
//!   below takes it out.
//! - **Reveal** gives the record and the salt, and where the
//!   commitment's output lies. That output was made [`REVEAL_FROM`]
//!   blocks ago at the least, and no more than [`REVEAL_UNTIL`]; it is taken
//!   out of the tree of outputs, and the name is registered, if its
//!   place has none.
//! - **Update** puts another record in the place of a registered
//!   name's. The key that owns the name signs what it is to become
//!   ([`Record::to_sign`]), and the new record has another owner: so a
//!   key signs for a name once, and hands it on.
//! - **Sweep** takes out the output of a commitment that was not
//!   revealed in its time. Anyone may: it is for whoever makes a block
//!   to keep the tree of outputs free of them.
//!
//! An operation is an item of its transaction, after the outputs, and
//! is done where it lies in the block ([`crate::logic`]). The
//! transaction's id takes each in, so the keys that sign the
//! transaction's inputs sign its operations, and pay for them.
//!
//! # How many
//!
//! A block has one commit at the most, and five reveals: so names are
//! taken at a rate that the chain sets, a block at a time, and not all
//! at once by whoever comes first. Those two are rules of the chain.
//! Updates and sweeps are as many as the block's bytes hold.

use crate::hash::{Digest, Domain, hash_in};
use crate::payment::{self, MEMO};
use crate::signature::{Public, Signature};
use crate::tree::EMPTY;
use std::fmt;

/// The most characters that a name has.
pub const MOST: usize = 32;

/// How many levels the tree of names has: a name's place is so many
/// bits of its hash.
pub const HEIGHT: usize = 128;

/// How many blocks after the block of its commitment a name may be
/// revealed from, and until: after that, the commitment may be swept.
///
/// Not from the next block: whoever makes blocks sees a reveal that
/// waits, and could commit to its name in one block and reveal it in
/// the next, with the reveal that it saw left out of both. With some
/// blocks between, it is to make every one of them for that, or the
/// reveal that it saw is in a block before its own may be.
pub const REVEAL_FROM: u32 = 6;
pub const REVEAL_UNTIL: u32 = 288;

/// How many commits a block may have, and how many reveals.
pub const COMMITS: u32 = 1;
pub const REVEALS: u32 = 5;

/// The kinds of operation, as a transaction's id has them.
pub const COMMIT: u32 = 1;
pub const REVEAL: u32 = 2;
pub const UPDATE: u32 = 3;
pub const SWEEP: u32 = 4;

/// A name: one to thirty-two characters, each a small letter, a digit
/// or `_`. It is held as thirty-two bytes, with nothing after the
/// last character, and one that is held is a name.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name {
	chars: [u8; MOST],
}

/// Whether `byte` is a character that a name may have.
fn is_char(byte: u8) -> bool {
	byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
}

impl Name {
	/// The name `name`: none, if it is not one.
	pub fn new(name: &str) -> Option<Self> {
		let bytes = name.as_bytes();
		if bytes.is_empty() || bytes.len() > MOST || !bytes.iter().all(|byte| is_char(*byte)) {
			return None;
		}
		let mut chars = [0; MOST];
		chars[..bytes.len()].copy_from_slice(bytes);
		Some(Self { chars })
	}

	/// The name whose thirty-two bytes are `chars`: none, if they are
	/// not a name's, with nothing after its last character.
	pub fn from_bytes(chars: &[u8; MOST]) -> Option<Self> {
		let len = chars.iter().position(|byte| *byte == 0).unwrap_or(MOST);
		let named = chars[..len].iter().all(|byte| is_char(*byte));
		let ended = chars[len..].iter().all(|byte| *byte == 0);
		(len > 0 && named && ended).then_some(Self { chars: *chars })
	}

	/// The thirty-two bytes that it is held as, and hashed as.
	pub fn bytes(&self) -> &[u8; MOST] {
		&self.chars
	}

	/// How many characters it has.
	pub fn len(&self) -> usize {
		self.chars
			.iter()
			.position(|byte| *byte == 0)
			.unwrap_or(MOST)
	}

	/// A name has a character: this is here for whoever asks.
	pub fn is_empty(&self) -> bool {
		false
	}

	pub fn as_str(&self) -> &str {
		std::str::from_utf8(&self.chars[..self.len()]).expect("the characters of a name")
	}

	/// The name's hash: what the chain knows it by.
	pub fn hash(&self) -> Digest {
		hash_in(Domain::Name, &[&self.chars])
	}

	/// Its place in the tree of names.
	pub fn place(&self) -> u128 {
		place(&self.hash())
	}
}

impl fmt::Display for Name {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(self.as_str())
	}
}

impl fmt::Debug for Name {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{:?}", self.as_str())
	}
}

/// The place in the tree of names of the name whose hash is `hash`:
/// its first sixteen bytes, as a number, the lowest first.
pub fn place(hash: &Digest) -> u128 {
	u128::from_le_bytes(hash[..16].try_into().expect("sixteen bytes"))
}

/// The commitment to registering the record whose hash is `record`,
/// with the salt `salt`. It is of the whole record: the name, the
/// owner, and what the name is to stand for. A reveal is signed by
/// nobody, and whoever sees one waiting could make another of the same
/// name, owner and salt: were what the name stands for no part of the
/// commitment, theirs could have it stand for what they liked.
pub fn commit(record: &Digest, salt: &Digest) -> Digest {
	hash_in(Domain::NameCommit, &[salt, record])
}

/// What a name is registered as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
	pub name: Name,
	/// The hash of the key that may change the record.
	pub owner: Digest,
	/// What the name stands for, to whoever looks it up.
	pub value: Digest,
	/// The owner's to fill: but for the last four bytes, which are the
	/// record's number ([`Record::serial`]).
	pub memo: Digest,
}

/// Where in a record's bytes its number lies ([`Record::serial`]).
pub const SERIAL: std::ops::Range<usize> = 28..32;

/// `bytes`, as a record's of the number nothing: for the tests.
#[cfg(test)]
pub fn unnumbered(mut bytes: Digest) -> Digest {
	bytes[SERIAL].fill(0);
	bytes
}

impl Record {
	/// The record's hash, which is the name's leaf in the tree of
	/// names: of the name's hash, the owner, the value and the bytes.
	pub fn hash(&self) -> Digest {
		let name = self.name.hash();
		hash_in(
			Domain::Record,
			&[&name, &self.owner, &self.value, &self.memo],
		)
	}

	/// The commitment that a reveal of this record with the salt
	/// `salt` is of.
	pub fn commit(&self, salt: &Digest) -> Digest {
		commit(&self.hash(), salt)
	}

	/// The record's number: nothing, of one that a name is revealed as,
	/// and one more with each update ([`crate::logic::Registers::update`]).
	/// So no record of a name is ever what an earlier one was, though it
	/// names the same owner and says the same: and what the owner's key
	/// signed for the record that the name had then is nothing to it now
	/// ([`Record::to_sign`]).
	pub fn serial(&self) -> u32 {
		u32::from_le_bytes(self.memo[SERIAL].try_into().expect("four bytes"))
	}

	/// The record, of the number `serial`.
	pub fn with_serial(mut self, serial: u32) -> Self {
		self.memo[SERIAL].copy_from_slice(&serial.to_le_bytes());
		self
	}

	/// What the key that owns the name signs, for the name's record to
	/// become this one: of the hash of the record that it has, `was`,
	/// and of this one's. So what is signed is that this record takes
	/// the place of that one, and is nothing to the name once its record
	/// is another: a key that the name comes back to, having signed for
	/// it before, has not signed for it to go where it went then. (No
	/// record that the name has is one that it had before: each is of a
	/// number one more than the last, [`Record::serial`].)
	pub fn to_sign(&self, was: &Digest) -> Digest {
		hash_in(Domain::NameUpdate, &[was, &self.hash()])
	}

	/// How many bytes a record is, as it is sent and kept.
	pub const BYTES: usize = 4 * 32;

	/// The record as it is sent and kept: the name's thirty-two bytes,
	/// the owner, the value, and the owner's bytes.
	pub fn to_bytes(&self) -> [u8; Self::BYTES] {
		let mut bytes = [0; Self::BYTES];
		let parts = [self.name.bytes(), &self.owner, &self.value, &self.memo];
		for (part, to) in parts.into_iter().zip(bytes.chunks_exact_mut(32)) {
			to.copy_from_slice(part);
		}
		bytes
	}

	/// The record that `bytes` are: none, if they are not so many, or
	/// the first of them are no name.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let bytes: &[u8; Self::BYTES] = bytes.try_into().ok()?;
		let part = |at: usize| -> Digest { bytes[32 * at..][..32].try_into().expect("32 bytes") };
		Some(Self {
			name: Name::from_bytes(&part(0))?,
			owner: part(1),
			value: part(2),
			memo: part(3),
		})
	}
}

/// An operation on names, as a transaction has it.
///
/// (An update has a signature, and so is some thousands of bytes where
/// the others are a hundred or two. There are few of them and they are
/// not kept long: it is left as it is.)
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
	/// The commitment, and the bytes that its output has.
	Commit { commit: Digest, memo: [u8; MEMO] },
	/// The record, the salt of its commitment, and where the
	/// commitment's output lies.
	Reveal {
		record: Record,
		salt: Digest,
		position: u64,
	},
	/// The record that the name is to have, the hash of the record
	/// that it has, the key that owns the name, and its signature of
	/// the two ([`Record::to_sign`]).
	Update {
		record: Record,
		was: Digest,
		key: Public,
		signature: Signature,
	},
	/// Where the output of a commitment lies that is past its time.
	Sweep { position: u64 },
}

impl Op {
	/// The position of the output that it takes out of the tree of
	/// outputs, if it takes one: a reveal its commitment's, and a
	/// sweep the one that it sweeps.
	pub fn takes(&self) -> Option<u64> {
		match self {
			Self::Reveal { position, .. } | Self::Sweep { position } => Some(*position),
			_ => None,
		}
	}

	/// What a transaction's id takes in of the operation
	/// ([`payment::with_operation`]): its kind, a position, and a hash.
	///
	/// A commit is taken in as the output that it makes: by that
	/// output's item. A reveal and an update, by the hash of the
	/// record: where a reveal's commitment lies, and its salt, are not
	/// in the id, nor is the key or the signature of an update. A
	/// sweep, by the position alone.
	pub fn taken_in(&self) -> (u32, u64, Digest) {
		match self {
			Op::Commit { commit, memo } => (COMMIT, 0, payment::item(commit, memo, 0)),
			Op::Reveal { record, .. } => (REVEAL, 0, record.hash()),
			Op::Update { record, .. } => (UPDATE, 0, record.hash()),
			Op::Sweep { position } => (SWEEP, *position, EMPTY),
		}
	}

	/// Whether the operation is signed as it is to be: an update has
	/// its key's signature of what the record is to become, and of the
	/// record that it says the name has. Whether that key owns the name,
	/// and the name has that record, is for whoever has the names to
	/// see. The
	/// other kinds have no signature of their own.
	pub fn signed(&self) -> bool {
		match self {
			Op::Update {
				record,
				was,
				key,
				signature,
			} => signature.verify(key, &record.to_sign(was)),
			_ => true,
		}
	}
}

#[cfg(test)]
mod test {
	use crate::hash::{Domain, hash_in};
	use crate::name::{COMMIT, Name, Op, REVEAL, Record, SWEEP, UPDATE, commit, place, unnumbered};
	use crate::payment;
	use crate::signature::Secret;
	use crate::tree::EMPTY;

	fn record(name: &str, owner: u8) -> Record {
		Record {
			name: Name::new(name).unwrap(),
			owner: [owner; 32],
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		}
	}

	#[test]
	fn name_named() {
		// What is a name, and what is not.
		let long = "z".repeat(32);
		for name in ["a", "abc_123", "_", "0", long.as_str()] {
			let made = Name::new(name).unwrap();
			assert_eq!((made.as_str(), made.len()), (name, name.len()));
			assert_eq!(format!("{}", made), name);
			assert_eq!(format!("{:?}", made), format!("{:?}", name));
			assert_eq!(Name::from_bytes(made.bytes()), Some(made));
			assert!(!made.is_empty());
		}
		let longer = "z".repeat(33);
		for none in ["", "A", "a b", "é", "a-b", "a.b", "a\0", longer.as_str()] {
			assert!(Name::new(none).is_none(), "{:?}", none);
		}
		// As bytes: the characters, and nothing after them.
		let mut bytes = [0; 32];
		assert_eq!(Name::from_bytes(&bytes), None);
		bytes[..3].copy_from_slice(b"abc");
		assert_eq!(Name::from_bytes(&bytes), Name::new("abc"));
		bytes[4] = b'd';
		assert_eq!(Name::from_bytes(&bytes), None);
		bytes[4] = 0;
		bytes[1] = b'B';
		assert_eq!(Name::from_bytes(&bytes), None);
		assert_eq!(Name::from_bytes(&[b'q'; 32]), Name::new(&"q".repeat(32)));
		// Its hash is of the thirty-two bytes, and its place the first
		// half of that.
		let name = Name::new("alice").unwrap();
		let mut bytes = [0; 32];
		bytes[..5].copy_from_slice(b"alice");
		assert_eq!(name.hash(), hash_in(Domain::Name, &[&bytes]));
		assert_eq!(name.place(), place(&name.hash()));
		let first: [u8; 16] = name.hash()[..16].try_into().unwrap();
		assert_eq!(name.place(), u128::from_le_bytes(first));
		assert_ne!(name.hash(), Name::new("alicf").unwrap().hash());
		assert_ne!(
			Name::new("a").unwrap().hash(),
			Name::new("aa").unwrap().hash()
		);
	}

	#[test]
	fn name_fuzz() {
		// A record, as bytes, and a great many things that are nearly
		// one: nothing that is read brings the node to a stop, and what
		// is read is written as the bytes that it was read from. And so
		// of what is typed for a name.
		let samples = [record("alice", 1).to_bytes().to_vec()];
		let read = crate::testing::fuzz_decoder("Record::from_bytes", &samples, 20_000, |bytes| {
			let record = Record::from_bytes(bytes)?;
			let _ = (record.hash(), record.name.place());
			Some(Some(record.to_bytes().to_vec()))
		});
		assert!(read > 0);
		crate::testing::fuzz_decoder("Name::new", &[b"alice".to_vec()], 20_000, |bytes| {
			let name = Name::new(&String::from_utf8_lossy(bytes))?;
			let _ = (name.place(), name.bytes());
			Some(None)
		});
	}

	#[test]
	fn name_record() {
		// A record's hash is of all that it says, and of its name: and
		// so are its commitment and what is signed to make it a name's.
		let alice = record("alice", 1);
		let mut others = [alice; 4];
		others[0].name = Name::new("alicf").unwrap();
		others[1].owner[0] ^= 1;
		others[2].value[31] ^= 1;
		others[3].memo[0] ^= 1;
		let was = [5; 32];
		for other in others {
			assert_ne!(other.hash(), alice.hash());
			assert_ne!(other.to_sign(&was), alice.to_sign(&was));
		}
		let (name, owner) = (alice.name.hash(), alice.owner);
		assert_eq!(
			alice.hash(),
			hash_in(
				Domain::Record,
				&[&name, &owner, &[3; 32], &unnumbered([4; 32])]
			)
		);
		assert_eq!(
			alice.to_sign(&was),
			hash_in(Domain::NameUpdate, &[&was, &alice.hash()])
		);
		assert_ne!(alice.to_sign(&was), alice.hash());
		// And of the record that it takes the place of.
		assert_ne!(alice.to_sign(&was), alice.to_sign(&[6; 32]));
		// The commitment: of the salt and the whole record, so that
		// what the name is to stand for is committed to with it.
		let made = alice.commit(&[9; 32]);
		assert_eq!(made, commit(&alice.hash(), &[9; 32]));
		assert_eq!(
			made,
			hash_in(Domain::NameCommit, &[&[9; 32], &alice.hash()])
		);
		assert_ne!(made, alice.commit(&[8; 32]));
		for other in others {
			assert_ne!(made, other.commit(&[9; 32]));
		}
		// As bytes, and back: and bytes that are not a record's, or
		// whose name is none, are none.
		let bytes = alice.to_bytes();
		assert_eq!(
			(bytes.len(), &bytes[..5], bytes[5]),
			(128, &b"alice"[..], 0)
		);
		assert_eq!((bytes[32], bytes[64], bytes[96]), (1, 3, 4));
		assert_eq!(Record::from_bytes(&bytes), Some(alice));
		assert_eq!(Record::from_bytes(&bytes[..127]), None);
		let mut other = bytes;
		other[0] = b'A';
		assert_eq!(Record::from_bytes(&other), None);
		other[0] = 0;
		assert_eq!(Record::from_bytes(&other), None);
	}

	#[test]
	fn name_operations() {
		// What a transaction's id takes in of each kind.
		let alice = record("alice", 1);
		let made = alice.commit(&[9; 32]);
		let committed = Op::Commit {
			commit: made,
			memo: [5; 20],
		};
		let item = payment::item(&made, &[5; 20], 0);
		assert_eq!(committed.taken_in(), (COMMIT, 0, item));
		let reveal = |salt: u8, position: u64| Op::Reveal {
			record: alice,
			salt: [salt; 32],
			position,
		};
		// Where a reveal's commitment lies, and its salt, are not in
		// it.
		assert_eq!(reveal(9, 5).taken_in(), (REVEAL, 0, alice.hash()));
		assert_eq!(reveal(9, 5).taken_in(), reveal(8, 7).taken_in());
		let secret = Secret::new(&[6; 32], 2);
		let update = |leaf: u32, of: &Record| Op::Update {
			record: alice,
			was: [5; 32],
			key: secret.public(),
			signature: secret.sign(leaf, &of.to_sign(&[5; 32])),
		};
		assert_eq!(update(0, &alice).taken_in(), (UPDATE, 0, alice.hash()));
		assert_eq!(update(0, &alice).taken_in(), update(1, &alice).taken_in());
		assert_eq!(Op::Sweep { position: 77 }.taken_in(), (SWEEP, 77, EMPTY));
		// An update is signed if its key signed what the record is to
		// become: the others have no signature.
		assert!(update(0, &alice).signed());
		assert!(!update(0, &record("alice", 2)).signed());
		assert!(committed.signed() && reveal(1, 1).signed());
		assert!(Op::Sweep { position: 0 }.signed());
	}
}
