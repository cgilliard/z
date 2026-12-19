//! The body of a block, and transactions, as they are sent and kept.
//!
//! # A block
//!
//! A block's body is what a node needs to keep the state, and no
//! more: the positions that it spends, the outputs that it makes, and
//! the records of the names that it puts ([`Body`]). Signatures and
//! keys are not in it, nor anything else of the transactions: the
//! block's proof stands for them, that they were signed and held to
//! the rules.
//!
//! ```text
//! body         how many positions spent (4), then each (6); how many
//!              outputs made (4), then each; how many records of names
//!              put (2), then each
//! output       what it is paid to (32), the amount (8), its bytes
//!              (20): of no amount, a commitment to a name, which the
//!              first 32 bytes are
//! record put   how many outputs were made before it (4), the record
//! ```
//!
//! A position is six bytes, as no position is of more than 41 bits
//! ([`crate::logic::CAPACITY`]). The positions are in the order that
//! the block's transactions spend them, and the outputs and the
//! records in the order that they make them: each record comes where
//! it does among the outputs, which is all that its count says. That
//! is what the header's hashes of what is spent and made are over
//! ([`Body::hashes`]).
//!
//! # A transaction
//!
//! A transaction is whole, as it goes from pool to pool, where its
//! signatures are checked: and as a block's transactions are, to whoever
//! proves the block.
//!
//! ```text
//! transactions how many (4), then each
//! transaction  how many inputs by keys (4), how many under policies
//!              (4), how many outputs (4), how many of them are
//!              covered (4), how many operations on names (4): then
//!              each input, each under a policy, each output, and each
//!              operation
//! input        the key, the amount (8), the position (8), the
//!              signature
//! under a policy  the amount (8), the position (8), which leaf (1),
//!              the four hashes beside its way up (32 each), the
//!              state (4), how many conditions (1), each of them, and
//!              then what is shown for each
//! condition    its kind (1), and then:
//!   signed (1)   how many sign (1), how many keys (1), each key's
//!                hash (32)
//!   lock (2)     the lock (32)
//!   after (3)    the height (4)
//!   older (4)    how many blocks (4)
//!   state (5)    the state (4)
//!   outputs (6)  the hash of the covered outputs (32)
//!   rebind (7)   the channel (32), how many sign (1), how many keys
//!                (1), each key's hash (32)
//! shown        for a condition that keys sign, for each of its keys:
//!              0, or 1 with the key and its signature. For a lock,
//!              what opens it (32). For the others, nothing
//! output       what it is paid to (32), the amount (8), its bytes (20)
//! operation    its kind (1), and then:
//!   commit (1)   the commitment (32), its bytes (20)
//!   reveal (2)   the record, the salt (32), the position (8)
//!   update (3)   the record, the key, the signature
//!   sweep (4)    the position (8)
//! key          its root (32), its seed (16), its height (1)
//! signature    its leaf (4), its randomizer (32), its 67 chains (32
//!              each), and the hashes beside the way up the key, as
//!              many as the key's height (32 each)
//! record       the name (32, with nothing after its last character),
//!              the owner (32), the value (32), the owner's bytes (32)
//! ```
//!
//! Numbers are the lowest byte first, as they are where they are
//! hashed. A body is read strictly: bytes that are not a body, in any
//! way, are none, and there is one way to write each.
//!
//! A block is sent and kept as its body with its proof after it
//! ([`pack`]): the proof is bytes here, and what they are is for
//! whoever checks it ([`crate::chained`]).
//!
//! No header is over these bytes as they are. A header says what its
//! block spends and makes ([`crate::chain`]), which is what a body
//! comes to ([`Body::hashes`]).

use crate::hash::{Digest, Domain, hash_in};
use crate::name::{COMMIT, Op, REVEAL, Record, SWEEP, UPDATE};
use crate::payment::{self, Input, MEMO, Output, Transaction};
use crate::policy::{
	AFTER, CONDITIONS, Condition, KEYS, LOCK, OLDER, OUTPUTS, REBIND, SIGNED, STATE, Shown, Spend,
};
use crate::signature::{CHAINS, HEIGHT_MOST, Public, Signature};

/// The most bytes that a body may be: and that transactions may be,
/// as they are written.
pub const MOST: usize = 2_000_000;

/// How many bytes a position spent is, in a body, and an output made,
/// and a record of a name put.
pub const SPENT: usize = 6;
pub const MADE: usize = 60;
pub const NAMED: usize = 4 + Record::BYTES;

/// The body of a block: what it spends, makes and names, in the
/// order that its transactions do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Body {
	/// The positions of the outputs that it takes out of the tree: by
	/// inputs, by inputs under policies, and by the operations on
	/// names that take one.
	pub spent: Vec<u64>,
	/// The outputs that it puts in, each at the next position. One of
	/// no amount is a commitment to a name, whose `key` is the
	/// commitment.
	pub made: Vec<Output>,
	/// The records of names that it puts, by reveals and by updates:
	/// each with how many outputs were made before it.
	pub named: Vec<(u32, Record)>,
}

impl Body {
	/// The body of the block of `transactions`.
	pub fn of(transactions: &[Transaction]) -> Self {
		let mut body = Self::default();
		for transaction in transactions {
			body.spent.extend(transaction.spends());
			body.made.extend(&transaction.outputs);
			for operation in &transaction.operations {
				let made = body.made.len() as u32;
				match operation {
					Op::Commit { commit, memo } => body.made.push(Output {
						key: *commit,
						amount: 0,
						memo: *memo,
					}),
					Op::Reveal { record, .. } | Op::Update { record, .. } => {
						body.named.push((made, *record));
					}
					Op::Sweep { .. } => {}
				}
			}
		}
		body
	}

	/// The commitment of the output `output`, as the tree has it: of
	/// its key and its amount, or the key itself, for a commitment to
	/// a name.
	pub fn commitment(output: &Output) -> Digest {
		match output.amount {
			0 => output.key,
			_ => output.commitment(),
		}
	}

	/// The hashes of all that it spends and of all that it makes, as
	/// the logic of its transactions takes them in
	/// ([`crate::logic::Registers`]): what its header is to say.
	pub fn hashes(&self) -> (Digest, Digest) {
		let spent = |spends: Digest, position: &u64| {
			hash_in(Domain::Spends, &[&spends, &position.to_le_bytes()])
		};
		let spends = self.spent.iter().fold([0; 32], spent);
		let mut makes = [0; 32];
		let mut named = self.named.iter().peekable();
		for at in 0..=self.made.len() {
			while let Some((_, record)) = named.next_if(|(before, _)| *before as usize == at) {
				makes = hash_in(Domain::Makes, &[&makes, &record.hash()]);
			}
			if let Some(output) = self.made.get(at) {
				let item = payment::item(&Self::commitment(output), &output.memo, output.amount);
				makes = hash_in(Domain::Makes, &[&makes, &item]);
			}
		}
		(spends, makes)
	}

	/// How many bytes `transaction` adds to a block's body: six for
	/// each position that it spends, sixty for each output that it
	/// makes, a commitment among them, and a record for each name
	/// that it puts.
	pub fn cost(transaction: &Transaction) -> usize {
		let mut cost = SPENT * transaction.spends().count() + MADE * transaction.outputs.len();
		for operation in &transaction.operations {
			cost += match operation {
				Op::Commit { .. } => MADE,
				Op::Reveal { .. } | Op::Update { .. } => NAMED,
				Op::Sweep { .. } => 0,
			};
		}
		cost
	}

	/// How many bytes it is, as it is written.
	pub fn len(&self) -> usize {
		4 + SPENT * self.spent.len() + 4 + MADE * self.made.len() + 2 + NAMED * self.named.len()
	}

	/// Whether it spends, makes and names nothing.
	pub fn is_empty(&self) -> bool {
		self.spent.is_empty() && self.made.is_empty() && self.named.is_empty()
	}

	/// Its bytes.
	pub fn encode(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(self.len());
		bytes.extend((self.spent.len() as u32).to_le_bytes());
		for position in &self.spent {
			bytes.extend(&position.to_le_bytes()[..SPENT]);
		}
		bytes.extend((self.made.len() as u32).to_le_bytes());
		for output in &self.made {
			bytes.extend(output.key);
			bytes.extend(output.amount.to_le_bytes());
			bytes.extend(output.memo);
		}
		bytes.extend((self.named.len() as u16).to_le_bytes());
		for (before, record) in &self.named {
			bytes.extend(before.to_le_bytes());
			bytes.extend(record.to_bytes());
		}
		bytes
	}

	/// The body that `bytes` are: none, if they are none, or more than
	/// a body may be. The records are to be in their order among the
	/// outputs, each after no more outputs than there are.
	pub fn decode(bytes: &[u8]) -> Option<Self> {
		if bytes.len() > MOST {
			return None;
		}
		let mut reading = Reading(bytes);
		let mut body = Self::default();
		// What is said to be there is to be there, before room is
		// made for it.
		let count = |reading: &Reading, count: usize, each: usize| {
			(count.checked_mul(each)? <= reading.0.len()).then_some(count)
		};
		let said = u32::from_le_bytes(reading.take()?) as usize;
		let spent = count(&reading, said, SPENT)?;
		body.spent.reserve(spent);
		for _ in 0..spent {
			let mut position = [0; 8];
			position[..SPENT].copy_from_slice(&reading.take::<SPENT>()?);
			body.spent.push(u64::from_le_bytes(position));
		}
		let said = u32::from_le_bytes(reading.take()?) as usize;
		let made = count(&reading, said, MADE)?;
		body.made.reserve(made);
		for _ in 0..made {
			let key = reading.take()?;
			let amount = u64::from_le_bytes(reading.take()?);
			let memo: [u8; MEMO] = reading.take()?;
			body.made.push(Output { key, amount, memo });
		}
		let said = usize::from(u16::from_le_bytes(reading.take()?));
		let named = count(&reading, said, NAMED)?;
		for _ in 0..named {
			let before = u32::from_le_bytes(reading.take()?);
			let after_last = body.named.last().is_some_and(|(last, _)| before < *last);
			if before as usize > body.made.len() || after_last {
				return None;
			}
			body.named.push((before, reading.record()?));
		}
		reading.0.is_empty().then_some(body)
	}
}

impl From<Vec<Transaction>> for Body {
	fn from(transactions: Vec<Transaction>) -> Self {
		Self::of(&transactions)
	}
}

impl From<&[Transaction]> for Body {
	fn from(transactions: &[Transaction]) -> Self {
		Self::of(transactions)
	}
}

/// The most bytes that a block's proof may be, and that a block may be
/// as it is sent and kept: its body's length, its body, and its proof.
pub const PROOF_MOST: usize = 1 << 20;
pub const BLOCK_MOST: usize = 4 + MOST + PROOF_MOST;

/// A block as it is sent and kept: how many bytes its body is (4), the
/// body, and then its proof, which is all the rest and may be nothing.
pub fn pack(body: &Body, proof: &[u8]) -> Vec<u8> {
	let body = body.encode();
	let mut bytes = Vec::with_capacity(4 + body.len() + proof.len());
	bytes.extend((body.len() as u32).to_le_bytes());
	bytes.extend(body);
	bytes.extend(proof);
	bytes
}

/// The body and the proof of the block that `bytes` are: none, if
/// they are no block, or more than one may be.
pub fn unpack(bytes: &[u8]) -> Option<(Body, Vec<u8>)> {
	let (length, rest) = bytes.split_at_checked(4)?;
	let length = u32::from_le_bytes(length.try_into().ok()?) as usize;
	let (body, proof) = rest.split_at_checked(length)?;
	if proof.len() > PROOF_MOST {
		return None;
	}
	Some((Body::decode(body)?, proof.to_vec()))
}

/// The bytes of `transactions`, whole.
pub fn encode(transactions: &[Transaction]) -> Vec<u8> {
	let mut bytes = Vec::new();
	bytes.extend((transactions.len() as u32).to_le_bytes());
	for transaction in transactions {
		let counts = [
			transaction.inputs.len(),
			transaction.policies.len(),
			transaction.outputs.len(),
			transaction.covered as usize,
			transaction.operations.len(),
		];
		for count in counts {
			bytes.extend((count as u32).to_le_bytes());
		}
		for input in &transaction.inputs {
			key_bytes(&mut bytes, &input.key);
			bytes.extend(input.amount.to_le_bytes());
			bytes.extend(input.position.to_le_bytes());
			signature_bytes(&mut bytes, &input.signature);
		}
		for spend in &transaction.policies {
			spend_bytes(&mut bytes, spend);
		}
		for output in &transaction.outputs {
			bytes.extend(output.key);
			bytes.extend(output.amount.to_le_bytes());
			bytes.extend(output.memo);
		}
		for operation in &transaction.operations {
			match operation {
				Op::Commit { commit, memo } => {
					bytes.push(COMMIT as u8);
					bytes.extend(commit);
					bytes.extend(memo);
				}
				Op::Reveal {
					record,
					salt,
					position,
				} => {
					bytes.push(REVEAL as u8);
					bytes.extend(record.to_bytes());
					bytes.extend(salt);
					bytes.extend(position.to_le_bytes());
				}
				Op::Update {
					record,
					was,
					key,
					signature,
				} => {
					bytes.push(UPDATE as u8);
					bytes.extend(record.to_bytes());
					bytes.extend(was);
					key_bytes(&mut bytes, key);
					signature_bytes(&mut bytes, signature);
				}
				Op::Sweep { position } => {
					bytes.push(SWEEP as u8);
					bytes.extend(position.to_le_bytes());
				}
			}
		}
	}
	bytes
}

/// Puts `spend` after `bytes`, as it is written: an input under a
/// policy.
fn spend_bytes(bytes: &mut Vec<u8>, spend: &Spend) {
	bytes.extend(spend.amount.to_le_bytes());
	bytes.extend(spend.position.to_le_bytes());
	bytes.push(spend.index as u8);
	for hash in &spend.beside {
		bytes.extend(hash);
	}
	bytes.extend(spend.state.to_le_bytes());
	bytes.push(spend.conditions.len() as u8);
	let keyed = |bytes: &mut Vec<u8>, by: u32, keys: &[[u8; 32]]| {
		bytes.extend([by as u8, keys.len() as u8]);
		keys.iter().for_each(|key| bytes.extend(key));
	};
	for condition in &spend.conditions {
		match condition {
			Condition::Signed { by, keys } => {
				bytes.push(SIGNED as u8);
				keyed(bytes, *by, keys);
			}
			Condition::Lock(lock) => {
				bytes.push(LOCK as u8);
				bytes.extend(lock);
			}
			Condition::After(number) | Condition::Older(number) | Condition::State(number) => {
				let kind = match condition {
					Condition::After(_) => AFTER,
					Condition::Older(_) => OLDER,
					_ => STATE,
				};
				bytes.push(kind as u8);
				bytes.extend(number.to_le_bytes());
			}
			Condition::Outputs(cover) => {
				bytes.push(OUTPUTS as u8);
				bytes.extend(cover);
			}
			Condition::Rebind { by, keys, channel } => {
				bytes.push(REBIND as u8);
				bytes.extend(channel);
				keyed(bytes, *by, keys);
			}
		}
	}
	for shown in &spend.shown {
		match shown {
			Shown::Signers(signers) => {
				for signer in signers {
					bytes.push(u8::from(signer.is_some()));
					if let Some((key, signature)) = signer {
						key_bytes(bytes, key);
						signature_bytes(bytes, signature);
					}
				}
			}
			Shown::Opened(opens) => bytes.extend(opens),
			Shown::Nothing => {}
		}
	}
}

/// Puts `key` after `bytes`, as it is written.
fn key_bytes(bytes: &mut Vec<u8>, key: &Public) {
	bytes.extend(key.root);
	bytes.extend(key.seed);
	bytes.push(key.height as u8);
}

/// Puts `signature` after `bytes`, as it is written.
fn signature_bytes(bytes: &mut Vec<u8>, signature: &Signature) {
	bytes.extend(signature.leaf.to_le_bytes());
	bytes.extend(signature.randomizer);
	for hash in signature.chains.iter().chain(&signature.beside) {
		bytes.extend(hash);
	}
}

/// Bytes that are being read, from the first on.
struct Reading<'a>(&'a [u8]);

impl Reading<'_> {
	/// The next `N` bytes, if there are so many.
	fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
		let (taken, rest) = self.0.split_at_checked(N)?;
		self.0 = rest;
		taken.try_into().ok()
	}

	/// The next `count` hashes.
	fn hashes(&mut self, count: usize) -> Option<Vec<[u8; 32]>> {
		(0..count).map(|_| self.take()).collect()
	}

	/// A key: none, if it is of no levels or of more than a key has.
	/// (A key of no levels would be one one-time key, with no way up
	/// from it: no wallet makes one, and no proof can show one.)
	fn key(&mut self) -> Option<Public> {
		let (root, seed) = (self.take()?, self.take()?);
		let [height] = self.take()?;
		let height = usize::from(height);
		(1..=HEIGHT_MOST)
			.contains(&height)
			.then_some(Public { root, seed, height })
	}

	/// A signature by a key of `height` levels.
	fn signature(&mut self, height: usize) -> Option<Signature> {
		let leaf = u32::from_le_bytes(self.take()?);
		let randomizer = self.take()?;
		let (chains, beside) = (self.hashes(CHAINS)?, self.hashes(height)?);
		Some(Signature {
			leaf,
			randomizer,
			chains,
			beside,
		})
	}

	/// A record: none, if its name is none.
	fn record(&mut self) -> Option<Record> {
		Record::from_bytes(&self.take::<{ Record::BYTES }>()?)
	}

	/// How many of a condition's keys sign, and the keys' hashes:
	/// none, if there are more than a condition may have.
	fn keyed(&mut self) -> Option<(u32, Vec<[u8; 32]>)> {
		let [by, count] = self.take()?;
		let keys = self.hashes(Some(usize::from(count)).filter(|count| *count <= KEYS)?)?;
		Some((u32::from(by), keys))
	}

	/// A condition: none, if it is of no kind.
	fn condition(&mut self) -> Option<Condition> {
		let [kind] = self.take()?;
		Some(match u32::from(kind) {
			SIGNED => {
				let (by, keys) = self.keyed()?;
				Condition::Signed { by, keys }
			}
			LOCK => Condition::Lock(self.take()?),
			AFTER => Condition::After(u32::from_le_bytes(self.take()?)),
			OLDER => Condition::Older(u32::from_le_bytes(self.take()?)),
			STATE => Condition::State(u32::from_le_bytes(self.take()?)),
			OUTPUTS => Condition::Outputs(self.take()?),
			REBIND => {
				let channel = self.take()?;
				let (by, keys) = self.keyed()?;
				Condition::Rebind { by, keys, channel }
			}
			_ => return None,
		})
	}

	/// An input under a policy: none, if it has no condition, or more
	/// than a leaf may have.
	fn spend(&mut self) -> Option<Spend> {
		let amount = u64::from_le_bytes(self.take()?);
		let position = u64::from_le_bytes(self.take()?);
		let [index] = self.take()?;
		let beside = [self.take()?, self.take()?, self.take()?, self.take()?];
		let state = u32::from_le_bytes(self.take()?);
		let [count] = self.take()?;
		if !(1..=CONDITIONS).contains(&usize::from(count)) {
			return None;
		}
		let conditions: Option<Vec<Condition>> = (0..count).map(|_| self.condition()).collect();
		let conditions = conditions?;
		let mut shown = Vec::with_capacity(conditions.len());
		for condition in &conditions {
			shown.push(match condition {
				Condition::Signed { keys, .. } | Condition::Rebind { keys, .. } => {
					let mut signers = Vec::with_capacity(keys.len());
					for _ in keys {
						signers.push(match self.take()? {
							[0] => None,
							[1] => {
								let key = self.key()?;
								Some((key, self.signature(key.height)?))
							}
							_ => return None,
						});
					}
					Shown::Signers(signers)
				}
				Condition::Lock(_) => Shown::Opened(self.take()?),
				_ => Shown::Nothing,
			});
		}
		Some(Spend {
			amount,
			position,
			conditions,
			index: u32::from(index),
			beside,
			shown,
			state,
		})
	}
}

/// The transactions that `bytes` are: none, if they are not
/// transactions. (How many bytes they may be is for whoever has them
/// to say: a node, of a transaction that a peer gives it, by what it
/// asks for at the most, [`crate::config::NodeConfig::max_tx_size`]. What
/// is read of them is made as it is read, so that a number that says
/// more than there is costs nothing.)
pub fn decode(bytes: &[u8]) -> Option<Vec<Transaction>> {
	let mut reading = Reading(bytes);
	let count = u32::from_le_bytes(reading.take()?);
	let mut transactions = Vec::new();
	for _ in 0..count {
		let inputs = u32::from_le_bytes(reading.take()?);
		let policies = u32::from_le_bytes(reading.take()?);
		let outputs = u32::from_le_bytes(reading.take()?);
		let covered = u32::from_le_bytes(reading.take()?);
		let operations = u32::from_le_bytes(reading.take()?);
		let mut transaction = Transaction {
			covered,
			..Transaction::default()
		};
		for _ in 0..inputs {
			let key = reading.key()?;
			let amount = u64::from_le_bytes(reading.take()?);
			let position = u64::from_le_bytes(reading.take()?);
			let signature = reading.signature(key.height)?;
			transaction.inputs.push(Input {
				key,
				amount,
				position,
				signature,
			});
		}
		for _ in 0..policies {
			transaction.policies.push(reading.spend()?);
		}
		for _ in 0..outputs {
			let key = reading.take()?;
			let amount = u64::from_le_bytes(reading.take()?);
			let memo: [u8; MEMO] = reading.take()?;
			transaction.outputs.push(Output { key, amount, memo });
		}
		for _ in 0..operations {
			let [kind] = reading.take()?;
			let operation = match u32::from(kind) {
				COMMIT => Op::Commit {
					commit: reading.take()?,
					memo: reading.take()?,
				},
				REVEAL => Op::Reveal {
					record: reading.record()?,
					salt: reading.take()?,
					position: u64::from_le_bytes(reading.take()?),
				},
				UPDATE => {
					let (record, was) = (reading.record()?, reading.take()?);
					let key = reading.key()?;
					let signature = reading.signature(key.height)?;
					Op::Update {
						record,
						was,
						key,
						signature,
					}
				}
				SWEEP => Op::Sweep {
					position: u64::from_le_bytes(reading.take()?),
				},
				_ => return None,
			};
			transaction.operations.push(operation);
		}
		transactions.push(transaction);
	}
	reading.0.is_empty().then_some(transactions)
}

#[cfg(test)]
mod test {
	use crate::body::{
		BLOCK_MOST, Body, MADE, MOST, NAMED, PROOF_MOST, SPENT, decode, encode, pack, unpack,
	};
	use crate::hash::{Domain, hash_in};
	use crate::name::{Name, Op, Record};
	use crate::payment::{Input, Output, Transaction};
	use crate::policy::{Condition, KEYS, Shown, Spend};
	use crate::signature::{CHAINS, Public, Signature};

	/// A transaction of the shape that one is, whatever it holds: with
	/// `inputs` inputs of keys of the height `height`.
	fn shaped(inputs: usize, height: usize) -> Transaction {
		let input = |at: usize| Input {
			key: Public {
				root: [at as u8; 32],
				seed: [7; 16],
				height,
			},
			amount: 1 << 40 | at as u64,
			position: 1 << 33 | at as u64,
			signature: Signature {
				leaf: 0x0102_0304,
				randomizer: [9; 32],
				chains: (0..CHAINS).map(|chain| [chain as u8; 32]).collect(),
				beside: (0..height).map(|level| [level as u8 + 100; 32]).collect(),
			},
		};
		let output = |at: u8| Output {
			key: [at; 32],
			amount: u64::from(at) + 5,
			memo: [at + 1; 20],
		};
		Transaction {
			inputs: (0..inputs).map(input).collect(),
			outputs: vec![output(1), output(2)],
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	#[test]
	fn body_round_trip() {
		// A body is read back as it was written: of no transaction, of
		// one with nothing in it, of some.
		let bodies = [
			vec![],
			vec![Transaction::default()],
			vec![shaped(0, 0), shaped(2, 4), shaped(1, 20), shaped(1, 1)],
		];
		for body in bodies {
			let bytes = encode(&body);
			assert_eq!(decode(&bytes), Some(body));
		}
		// But a key of no levels is none, and nor is one of more than a
		// key has.
		for height in [0, crate::signature::HEIGHT_MOST + 1] {
			assert_eq!(decode(&encode(&[shaped(1, height)])), None);
		}
		// Each thing at its place, numbers the lowest byte first.
		let bytes = encode(&[shaped(1, 2)]);
		let head = [
			1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		];
		assert_eq!(bytes[..24], head);
		assert_eq!(bytes[24 + 48], 2);
		assert_eq!(bytes[24 + 49..][..8], (1u64 << 40).to_le_bytes());
		assert_eq!(bytes[24 + 65..][..4], [4, 3, 2, 1]);
		// An input of a key of four levels, and an output.
		let input = 32 + 16 + 1 + 8 + 8 + 4 + 32 + 32 * CHAINS + 32 * 4;
		assert_eq!(encode(&[shaped(1, 4)]).len(), 4 + 20 + input + 2 * 60);
		assert_eq!(input, 2373);
	}

	/// A transaction with one of each operation on names, after an
	/// output.
	fn named() -> Transaction {
		let record = Record {
			name: Name::new("alice_1").unwrap(),
			owner: [1; 32],
			value: [2; 32],
			memo: crate::name::unnumbered([3; 32]),
		};
		let signed = shaped(1, 3).inputs.remove(0);
		let mut transaction = shaped(0, 0);
		transaction.operations = vec![
			Op::Commit {
				commit: [4; 32],
				memo: [5; 20],
			},
			Op::Reveal {
				record,
				salt: [6; 32],
				position: 1 << 34 | 7,
			},
			Op::Update {
				record,
				was: [9; 32],
				key: signed.key,
				signature: signed.signature,
			},
			Op::Sweep { position: 8 },
		];
		transaction
	}

	#[test]
	fn body_operations() {
		// A transaction's operations on names are written after its
		// outputs, each by its kind: and read back as they were.
		let body = vec![shaped(1, 2), named(), shaped(0, 0)];
		let bytes = encode(&body);
		assert_eq!(decode(&bytes), Some(body));
		let bytes = encode(&[named()]);
		let head = [
			1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0,
		];
		assert_eq!(bytes[..24], head);
		let at = 24 + 2 * 60;
		// A commit: its kind, the commitment and its bytes.
		assert_eq!((bytes[at], bytes[at + 1], bytes[at + 33]), (1, 4, 5));
		// A reveal: the record, the salt, the position.
		let at = at + 53;
		assert_eq!((bytes[at], &bytes[at + 1..at + 9]), (2, &b"alice_1\0"[..]));
		assert_eq!((bytes[at + 33], bytes[at + 129]), (1, 6));
		assert_eq!(bytes[at + 161..][..8], (1u64 << 34 | 7).to_le_bytes());
		// An update: the record, the hash of the one that it takes the
		// place of, the key and the signature.
		let at = at + 169;
		let signed = 32 + 32 + 16 + 1 + 4 + 32 + 32 * CHAINS + 32 * 3;
		assert_eq!(
			(
				bytes[at],
				bytes[at + 1],
				bytes[at + 129],
				bytes[at + 161 + 48]
			),
			(3, b'a', 9, 3)
		);
		// A sweep: the position.
		let at = at + 129 + signed;
		assert_eq!(bytes[at..], [4, 8, 0, 0, 0, 0, 0, 0, 0]);
		// Cut short anywhere, it is none: as is one whose operation is
		// of no kind, whose record's name is none, or whose key is too
		// tall.
		for len in 0..bytes.len() {
			assert_eq!(decode(&bytes[..len]), None, "{} bytes", len);
		}
		let other = |at: usize, to: u8| {
			let mut other = bytes.clone();
			other[at] = to;
			decode(&other)
		};
		let first = 24 + 2 * 60;
		assert_eq!(other(first, 0), None);
		assert_eq!(other(first, 5), None);
		assert_eq!(other(first + 53 + 1, b'A'), None);
		assert_eq!(other(first + 53 + 9, b'x'), None);
		assert_eq!(other(first + 53 + 169 + 161 + 48, 21), None);
		assert!(other(first + 1, 9).is_some());
	}

	/// A transaction with an input under a policy, which shows a leaf
	/// of every kind of condition but one, and an input that shows
	/// that one: after an input by a key, and before two outputs, of
	/// which one is covered.
	fn under() -> Transaction {
		let signer = |at: usize, height: usize| {
			let signed = shaped(at + 1, height).inputs.remove(at);
			Some((signed.key, signed.signature))
		};
		let first = Spend {
			amount: 1 << 41 | 5,
			position: 1 << 35 | 6,
			conditions: vec![
				Condition::Signed {
					by: 2,
					keys: vec![[1; 32], [2; 32], [3; 32]],
				},
				Condition::Lock([4; 32]),
				Condition::After(0x0102_0304),
				Condition::Older(7),
			],
			index: 9,
			beside: [[11; 32], [12; 32], [13; 32], [14; 32]],
			shown: vec![
				Shown::Signers(vec![signer(0, 2), None, signer(2, 3)]),
				Shown::Opened([15; 32]),
				Shown::Nothing,
				Shown::Nothing,
			],
			state: 0,
		};
		let second = Spend {
			conditions: vec![
				Condition::Rebind {
					by: 1,
					keys: vec![[5; 32]],
					channel: [6; 32],
				},
				Condition::State(8),
				Condition::Outputs([7; 32]),
			],
			shown: vec![
				Shown::Signers(vec![signer(0, 1)]),
				Shown::Nothing,
				Shown::Nothing,
			],
			state: 0x0506_0708,
			..first.clone()
		};
		Transaction {
			policies: vec![first, second],
			covered: 1,
			..shaped(1, 2)
		}
	}

	#[test]
	fn body_policies() {
		// A transaction's inputs under policies are written after its
		// other inputs, each with the leaf that it shows and what it
		// shows for each condition: and read back as they were.
		let body = vec![shaped(1, 2), under(), named()];
		let bytes = encode(&body);
		assert_eq!(decode(&bytes), Some(body));
		let bytes = encode(&[under()]);
		let head = [
			1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
		];
		assert_eq!(bytes[..24], head);
		// After the input by a key: the amount, the position, which
		// leaf, the hashes beside its way, the state, and how many
		// conditions.
		let signed = |height: usize| 32 + 16 + 1 + 4 + 32 + 32 * CHAINS + 32 * height;
		let at = 24 + 16 + signed(2);
		assert_eq!(bytes[at..][..8], (1u64 << 41 | 5).to_le_bytes());
		assert_eq!(bytes[at + 8..][..8], (1u64 << 35 | 6).to_le_bytes());
		assert_eq!(
			(bytes[at + 16], bytes[at + 17], bytes[at + 17 + 96]),
			(9, 11, 14)
		);
		assert_eq!(bytes[at + 145..][..5], [0, 0, 0, 0, 4]);
		// The conditions: keys that sign, a lock, a height, an age.
		let at = at + 150;
		assert_eq!(bytes[at..][..4], [1, 2, 3, 1]);
		assert_eq!((bytes[at + 3 + 96], bytes[at + 3 + 96 + 1]), (2, 4));
		let at = at + 3 + 96 + 33;
		assert_eq!(bytes[at..][..10], [3, 4, 3, 2, 1, 4, 7, 0, 0, 0]);
		// What is shown: for each key, whether it signs, and if so the
		// key and its signature; and what opens the lock.
		let at = at + 10;
		assert_eq!((bytes[at], bytes[at + 1 + 48]), (1, 2));
		let at = at + 1 + signed(2);
		assert_eq!((bytes[at], bytes[at + 1], bytes[at + 2 + 48]), (0, 1, 3));
		let at = at + 2 + signed(3);
		assert_eq!(bytes[at..][..32], [15; 32][..]);
		// The second: its state, and a channel's keys, a state, and
		// the covered outputs.
		let at = at + 32;
		assert_eq!(bytes[at + 145..][..5], [8, 7, 6, 5, 3]);
		let at = at + 150;
		assert_eq!(
			(bytes[at], bytes[at + 1], bytes[at + 33..][..3].to_vec()),
			(7, 6, vec![1, 1, 5])
		);
		let at = at + 35 + 32;
		assert_eq!(bytes[at..][..5], [5, 8, 0, 0, 0]);
		assert_eq!((bytes[at + 5], bytes[at + 6], bytes[at + 38]), (6, 7, 1));
		assert_eq!(bytes.len(), at + 38 + 1 + signed(1) + 2 * 60);
		// Cut short anywhere, it is none: as is one with a condition
		// of no kind, a leaf of no condition or of too many, more keys
		// than a condition may have, or a signer that is neither there
		// nor not.
		for len in 0..bytes.len() {
			assert_eq!(decode(&bytes[..len]), None, "{} bytes", len);
		}
		let other = |at: usize, to: u8| {
			let mut other = bytes.clone();
			other[at] = to;
			decode(&other)
		};
		let first = 24 + 16 + signed(2);
		assert_eq!(other(first + 149, 0), None);
		assert_eq!(other(first + 149, 5), None);
		assert_eq!(other(first + 150, 0), None);
		assert_eq!(other(first + 150, 8), None);
		assert_eq!(other(first + 152, KEYS as u8 + 1), None);
		let shown = first + 150 + 3 + 96 + 33 + 10;
		assert_eq!(other(shown, 2), None);
		assert_eq!(other(shown + 1 + 48, 21), None);
		// Which leaf, and how many sign, are numbers: what they may
		// be is not for whoever reads the bytes.
		assert!(other(first + 16, 200).is_some() && other(first + 151, 9).is_some());
		// With every key that a condition may have, and none signing.
		let mut most = under();
		most.policies[0].conditions[0] = Condition::Signed {
			by: KEYS as u32,
			keys: vec![[1; 32]; KEYS],
		};
		most.policies[0].shown[0] = Shown::Signers(vec![None; KEYS]);
		assert_eq!(decode(&encode(&[most.clone()])), Some(vec![most]));
	}

	#[test]
	fn body_of_block() {
		// A block's body is what its transactions spend, make and
		// name, in their order: and none of their keys or signatures.
		let (payment, naming) = (shaped(2, 4), named());
		let body = Body::of(&[payment.clone(), naming.clone()]);
		let positions = payment.inputs.iter().map(|input| input.position);
		let mut spent: Vec<u64> = positions.collect();
		spent.extend([1 << 34 | 7, 8]);
		assert_eq!(body.spent, spent);
		// The outputs, and the commitment as an output of no amount
		// whose key is the commitment.
		let commit = Output {
			key: [4; 32],
			amount: 0,
			memo: [5; 20],
		};
		let mut made = payment.outputs.clone();
		made.extend(naming.outputs.clone());
		made.push(commit);
		assert_eq!(body.made, made);
		assert_eq!(Body::commitment(&commit), [4; 32]);
		assert_eq!(Body::commitment(&made[0]), made[0].commitment());
		// The reveal and the update each put the record, after all
		// the outputs that were made before them, the commitment's
		// among them.
		let Op::Reveal { record, .. } = naming.operations[1] else {
			panic!("a reveal");
		};
		assert_eq!(body.named, [(5, record), (5, record)]);
		// Its bytes: six a position, sixty an output, and the record
		// with its place among the outputs.
		let bytes = body.encode();
		assert_eq!(bytes.len(), body.len());
		assert_eq!(body.len(), 4 + 4 * SPENT + 4 + 5 * MADE + 2 + 2 * NAMED);
		assert_eq!((SPENT, MADE, NAMED), (6, 60, 132));
		assert_eq!(Body::decode(&bytes), Some(body.clone()));
		assert_eq!(
			Body::from(vec![payment.clone()]),
			Body::of(std::slice::from_ref(&payment))
		);
		// A payment of one input and two outputs is 126 bytes of a
		// block, whatever its signature: some 2,500 as it is sent.
		let paid = Body::of(&[shaped(1, 4)]);
		assert_eq!(paid.len() - Body::default().len(), SPENT + 2 * MADE);
		assert_eq!(Body::cost(&shaped(1, 4)), SPENT + 2 * MADE);
		let both = Body::cost(&payment) + Body::cost(&naming);
		assert_eq!(body.len(), Body::default().len() + both);
		assert!(encode(&[shaped(1, 4)]).len() > 2400);
		assert_eq!(Body::default().len(), 10);
		assert!(Body::default().is_empty() && !paid.is_empty());
		// What it spends and makes, as the logic takes them in: the
		// positions as eight bytes, and the items, the records'
		// hashes where they come among them.
		let fold = |all: &[[u8; 32]], domain| {
			all.iter()
				.fold([0; 32], |so_far, one| hash_in(domain, &[&so_far, one]))
		};
		let spends = body.spent.iter().fold([0; 32], |so_far, position| {
			hash_in(Domain::Spends, &[&so_far, &position.to_le_bytes()])
		});
		let mut items: Vec<[u8; 32]> = made.iter().map(Output::item).collect();
		items[4] = crate::payment::item(&[4; 32], &[5; 20], 0);
		items.extend([record.hash(), record.hash()]);
		assert_eq!(body.hashes(), (spends, fold(&items, Domain::Makes)));
	}

	#[test]
	fn body_fuzz() {
		// Transactions, a body, and a block with its proof, and a great
		// many things that are nearly each: nothing that is read brings
		// the node to a stop, and what is read is written as the bytes
		// that it was read from.
		let transactions = vec![shaped(1, 3), named(), under(), shaped(0, 0)];
		let samples = [encode(&transactions), encode(&[shaped(2, 4)]), encode(&[])];
		crate::testing::fuzz_decoder("body::decode", &samples, 4_000, |bytes| {
			let transactions = decode(bytes)?;
			let _ = Body::of(&transactions);
			Some(Some(encode(&transactions)))
		});
		let bodies = [Body::of(&transactions), Body::default()];
		let samples: Vec<Vec<u8>> = bodies.iter().map(Body::encode).collect();
		crate::testing::fuzz_decoder("Body::decode", &samples, 20_000, |bytes| {
			let body = Body::decode(bytes)?;
			let _ = (body.len(), body.is_empty());
			Some(Some(body.encode()))
		});
		let samples = [pack(&bodies[0], &[7; 100]), pack(&bodies[1], &[])];
		crate::testing::fuzz_decoder("body::unpack", &samples, 20_000, |bytes| {
			let (body, proof) = unpack(bytes)?;
			Some(Some(pack(&body, &proof)))
		});
	}

	#[test]
	fn body_packed() {
		// A block is its body and its proof: read back as written,
		// with a proof or with none.
		let body = Body::of(&[shaped(1, 2), named()]);
		for proof in [vec![], vec![7u8; 1000]] {
			let bytes = pack(&body, &proof);
			assert_eq!(bytes.len(), 4 + body.len() + proof.len());
			assert_eq!(unpack(&bytes), Some((body.clone(), proof)));
		}
		let empty = Body::default();
		assert_eq!(
			pack(&empty, &[]),
			[10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
		);
		// What is no block: too short to say how long its body is, a
		// body that is not all there or is none, a proof of more than
		// one may be.
		let bytes = pack(&body, &[1, 2, 3]);
		for len in 0..bytes.len() - 3 {
			assert_eq!(unpack(&bytes[..len]), None, "{} bytes", len);
		}
		let mut other = bytes.clone();
		other[0] ^= 1;
		assert_eq!(unpack(&other), None);
		let most = pack(&empty, &vec![0; PROOF_MOST]);
		assert!(unpack(&most).is_some());
		assert_eq!(most.len(), 4 + 10 + PROOF_MOST);
		assert_eq!(BLOCK_MOST, 4 + MOST + PROOF_MOST);
		assert_eq!(unpack(&pack(&empty, &vec![0; PROOF_MOST + 1])), None);
	}

	#[test]
	fn body_of_block_strict() {
		// Bytes that are not a block's body are none: cut short
		// anywhere, with more after, saying more of a thing than they
		// have, with a record after more outputs than there are or
		// before the record before it, or of more than a body may be.
		let body = Body::of(&[shaped(1, 2), named()]);
		let bytes = body.encode();
		for len in 0..bytes.len() {
			assert_eq!(Body::decode(&bytes[..len]), None, "{} bytes", len);
		}
		let mut more = bytes.clone();
		more.push(0);
		assert_eq!(Body::decode(&more), None);
		for count in [[0xff, 0xff, 0xff, 0xff], [0, 0, 0, 1]] {
			let mut said = bytes.clone();
			said[..4].copy_from_slice(&count);
			assert_eq!(Body::decode(&said), None);
		}
		let named = 4 + SPENT * body.spent.len() + 4 + MADE * body.made.len() + 2;
		let mut past = bytes.clone();
		past[named..named + 4].copy_from_slice(&(body.made.len() as u32 + 1).to_le_bytes());
		assert_eq!(Body::decode(&past), None);
		let mut late = bytes.clone();
		let second = named + NAMED;
		late[second..second + 4].copy_from_slice(&(body.made.len() as u32 - 1).to_le_bytes());
		assert_eq!(Body::decode(&late), None);
		let mut first = bytes.clone();
		first[named..named + 4].copy_from_slice(&0u32.to_le_bytes());
		assert!(Body::decode(&first).is_some());
		// The most that a body may be is one, and a byte more is not.
		let outputs = (MOST - 10) / MADE;
		let made = Body {
			made: vec![shaped(0, 0).outputs[0]; outputs],
			..Body::default()
		};
		assert!(made.len() <= MOST && made.len() + MADE > MOST);
		assert_eq!(Body::decode(&made.encode()), Some(made.clone()));
		let mut over = made;
		over.made.push(over.made[0]);
		assert_eq!(Body::decode(&over.encode()), None);
	}

	#[test]
	fn body_strict() {
		// Bytes that are not a body are none: cut short anywhere, with
		// more after, of a key too tall, or of more than a body may be.
		let bytes = encode(&[shaped(1, 3), shaped(0, 0)]);
		assert!(decode(&bytes).is_some());
		for len in 0..bytes.len() {
			assert_eq!(decode(&bytes[..len]), None, "{} bytes", len);
		}
		let mut more = bytes.clone();
		more.push(0);
		assert_eq!(decode(&more), None);
		let mut tall = bytes.clone();
		tall[24 + 48] = 21;
		assert_eq!(decode(&tall), None);
		// One that says more transactions than it has, however many.
		assert_eq!(decode(&[0xff, 0xff, 0xff, 0xff]), None);
		// Or more of something than it has: of each thing in turn.
		// How many outputs are covered is a number, and no thing.
		for count in 0..5 {
			let mut bytes = vec![0; 24];
			bytes[0] = 1;
			bytes[4 + 4 * count..][..4].copy_from_slice(&[0xff; 4]);
			assert_eq!(decode(&bytes).is_some(), count == 3, "count {}", count);
		}
		// Each is of as many things as a number of four bytes says: so
		// that what is written of one of more than 65,535 outputs is
		// that one, and not one of fewer.
		let mut wide = shaped(1, 2);
		let output = wide.outputs[0];
		wide.outputs = vec![output; 65_537];
		wide.covered = 70_000;
		let bytes = encode(std::slice::from_ref(&wide));
		assert_eq!(bytes[12..20], [1, 0, 1, 0, 0x70, 0x11, 1, 0]);
		assert_eq!(decode(&bytes), Some(vec![wide]));
	}
}
