//! The body of a block: its transactions, as they are sent and kept.
//!
//! ```text
//! body         how many transactions (4), then each
//! transaction  how many inputs (2), how many outputs (2), then each
//! input        the key: its root (32), its seed (16), its height (1)
//!              the amount (8), the position (8)
//!              the signature: its leaf (4), its randomizer (32),
//!              its 67 chains (32 each), and the hashes beside the
//!              way up the key, as many as the key's height (32 each)
//! output       what it is paid to (32), the amount (8), its bytes (20)
//! ```
//!
//! Numbers are the lowest byte first, as they are where they are
//! hashed. A body is read strictly: bytes that are not a body, in any
//! way, are none, and there is one way to write each.
//!
//! No header is over these bytes. A header says what its block spends
//! and makes ([`crate::chain`]), and the signatures are not in that:
//! so a body is known for its header's by being applied.

use crate::payment::{Input, MEMO, Output, Transaction};
use crate::signature::{CHAINS, HEIGHT_MOST, Public, Signature};

/// The most bytes that a body may be.
pub const MOST: usize = 2_000_000;

/// The bytes of the body whose transactions are `transactions`.
pub fn encode(transactions: &[Transaction]) -> Vec<u8> {
	let mut bytes = Vec::new();
	bytes.extend((transactions.len() as u32).to_le_bytes());
	for transaction in transactions {
		bytes.extend((transaction.inputs.len() as u16).to_le_bytes());
		bytes.extend((transaction.outputs.len() as u16).to_le_bytes());
		for input in &transaction.inputs {
			bytes.extend(input.key.root);
			bytes.extend(input.key.seed);
			bytes.push(input.key.height as u8);
			bytes.extend(input.amount.to_le_bytes());
			bytes.extend(input.position.to_le_bytes());
			let signature = &input.signature;
			bytes.extend(signature.leaf.to_le_bytes());
			bytes.extend(signature.randomizer);
			for hash in signature.chains.iter().chain(&signature.beside) {
				bytes.extend(hash);
			}
		}
		for output in &transaction.outputs {
			bytes.extend(output.key);
			bytes.extend(output.amount.to_le_bytes());
			bytes.extend(output.memo);
		}
	}
	bytes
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
}

/// The transactions of the body that `bytes` are: none, if they are
/// not a body, or are more than a body may be.
pub fn decode(bytes: &[u8]) -> Option<Vec<Transaction>> {
	if bytes.len() > MOST {
		return None;
	}
	let mut reading = Reading(bytes);
	let count = u32::from_le_bytes(reading.take()?);
	let mut transactions = Vec::new();
	for _ in 0..count {
		let inputs = u16::from_le_bytes(reading.take()?);
		let outputs = u16::from_le_bytes(reading.take()?);
		let mut transaction = Transaction::default();
		for _ in 0..inputs {
			let (root, seed) = (reading.take()?, reading.take()?);
			let [height] = reading.take()?;
			let height = usize::from(height);
			if height > HEIGHT_MOST {
				return None;
			}
			let amount = u64::from_le_bytes(reading.take()?);
			let position = u64::from_le_bytes(reading.take()?);
			let leaf = u32::from_le_bytes(reading.take()?);
			let randomizer = reading.take()?;
			let (chains, beside) = (reading.hashes(CHAINS)?, reading.hashes(height)?);
			transaction.inputs.push(Input {
				key: Public { root, seed, height },
				amount,
				position,
				signature: Signature {
					leaf,
					randomizer,
					chains,
					beside,
				},
			});
		}
		for _ in 0..outputs {
			let key = reading.take()?;
			let amount = u64::from_le_bytes(reading.take()?);
			let memo: [u8; MEMO] = reading.take()?;
			transaction.outputs.push(Output { key, amount, memo });
		}
		transactions.push(transaction);
	}
	reading.0.is_empty().then_some(transactions)
}

#[cfg(test)]
mod test {
	use crate::body::{MOST, decode, encode};
	use crate::payment::{Input, Output, Transaction};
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
		}
	}

	#[test]
	fn body_round_trip() {
		// A body is read back as it was written: of no transaction, of
		// one with nothing in it, of some.
		let bodies = [
			vec![],
			vec![Transaction::default()],
			vec![shaped(0, 0), shaped(2, 4), shaped(1, 20), shaped(1, 0)],
		];
		for body in bodies {
			let bytes = encode(&body);
			assert_eq!(decode(&bytes), Some(body));
		}
		// Each thing at its place, numbers the lowest byte first.
		let bytes = encode(&[shaped(1, 2)]);
		assert_eq!(bytes[..8], [1, 0, 0, 0, 1, 0, 2, 0]);
		assert_eq!(bytes[8 + 48], 2);
		assert_eq!(bytes[8 + 49..][..8], (1u64 << 40).to_le_bytes());
		assert_eq!(bytes[8 + 65..][..4], [4, 3, 2, 1]);
		// An input of a key of four levels, and an output.
		let input = 32 + 16 + 1 + 8 + 8 + 4 + 32 + 32 * CHAINS + 32 * 4;
		assert_eq!(encode(&[shaped(1, 4)]).len(), 4 + 4 + input + 2 * 60);
		assert_eq!(input, 2373);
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
		tall[8 + 48] = 21;
		assert_eq!(decode(&tall), None);
		// One that says more transactions than it has, however many.
		assert_eq!(decode(&[0xff, 0xff, 0xff, 0xff]), None);
		assert_eq!(decode(&[1, 0, 0, 0, 0xff, 0xff, 0, 0]), None);
		// The most that a body may be is one, and a byte more is not.
		let mut most = vec![0u8; MOST];
		let empty = (MOST - 4) / 4;
		most[..4].copy_from_slice(&(empty as u32).to_le_bytes());
		assert_eq!(decode(&most).map(|body| body.len()), Some(empty));
		most.extend([0; 4]);
		most[..4].copy_from_slice(&(empty as u32 + 1).to_le_bytes());
		assert_eq!(decode(&most), None);
	}
}
