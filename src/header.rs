//! A block's header: what a node keeps of every block, and what work
//! is done on.
//!
//! A header names the header before it, says what its block does and
//! what the state is after it, and has what the work was done with.
//! It is hashed in three:
//!
//! - **The rest** is the hash of what the proofs hold to and do not
//!   read: the height, the time, what the block spends and makes, the
//!   state after, and the miner's own bytes.
//! - **What the work is done on** is the hash of the id of the header
//!   before, what the chain's proof states with this block in, and
//!   the rest. It is all of the header but the nonce and the mix, and
//!   is what a miner hashes with one nonce after another
//!   ([`crate::work`]).
//! - **The id** is the hash of that, the nonce and the mix. It is what
//!   the header after names.
//!
//! A block's proof shows the work of the header before it
//! ([`crate::block`]): the id is made there, from what the work was
//! done on, the nonce and the mix that the work came to, so that a
//! header of that id is one whose mix is the work's. Whether the
//! result of the work meets a target is a node's to see, from the
//! header and two hashes.

use crate::hash::{Digest, Domain, hash_in};
use crate::work::{self, Params};

/// A header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
	/// The id of the header before: nothing, for the first.
	pub before: Digest,
	pub height: u32,
	/// When it was made, in seconds.
	pub time: u64,
	/// What the block spends and makes, hashed.
	pub body: Digest,
	/// The state after the block.
	pub state: Digest,
	/// What the chain's proof states with this block in.
	pub statement: Digest,
	/// The miner's own bytes: anything.
	pub aux: Digest,
	/// What the work mixed, hashed, and the nonce that it was done
	/// with.
	pub mix: Digest,
	pub nonce: Digest,
}

/// How many bytes a header is.
pub const BYTES: usize = 236;

impl Header {
	/// The hash of what the proofs hold to and do not read.
	pub fn rest(&self) -> Digest {
		let (height, time) = (self.height.to_le_bytes(), self.time.to_le_bytes());
		hash_in(
			Domain::HeaderRest,
			&[&height, &time, &self.body, &self.state, &self.aux],
		)
	}

	/// What the work is done on: all but the nonce and the mix.
	pub fn work(&self) -> Digest {
		hash_in(
			Domain::HeaderWork,
			&[&self.before, &self.statement, &self.rest()],
		)
	}

	/// The id.
	pub fn id(&self) -> Digest {
		hash_in(Domain::Header, &[&self.work(), &self.nonce, &self.mix])
	}

	/// The result of the header's work, if its mix is what the work
	/// comes to: with no table, from the text. It is then to be held
	/// against the header's target.
	pub fn worked(&self, params: &Params) -> Option<Digest> {
		work::checked(params, self.height, &self.work(), &self.nonce, &self.mix)
	}

	/// The header as it is sent and kept.
	pub fn to_bytes(&self) -> [u8; BYTES] {
		let mut bytes = Vec::with_capacity(BYTES);
		bytes.extend(self.before);
		bytes.extend(self.height.to_le_bytes());
		bytes.extend(self.time.to_le_bytes());
		for hash in [
			&self.body,
			&self.state,
			&self.statement,
			&self.aux,
			&self.mix,
			&self.nonce,
		] {
			bytes.extend(hash);
		}
		bytes.try_into().expect("so many bytes")
	}

	/// The header that `bytes` are, which any bytes of that number
	/// are.
	pub fn from_bytes(bytes: &[u8; BYTES]) -> Self {
		let hash = |from: usize| -> Digest { bytes[from..from + 32].try_into().expect("32 bytes") };
		Self {
			before: hash(0),
			height: u32::from_le_bytes(bytes[32..36].try_into().expect("four bytes")),
			time: u64::from_le_bytes(bytes[36..44].try_into().expect("eight bytes")),
			body: hash(44),
			state: hash(76),
			statement: hash(108),
			aux: hash(140),
			mix: hash(172),
			nonce: hash(204),
		}
	}
}

#[cfg(test)]
mod test {
	use crate::hash::{Domain, hash_in};
	use crate::header::{BYTES, Header};
	use crate::work::{Params, work};

	/// Work that is quick.
	const SMALL: Params = Params {
		steps: 4,
		reads: 2,
		log_items: 6,
		log_most: 8,
		epoch: 10,
		log_cache: 6,
	};

	fn header() -> Header {
		Header {
			before: [1; 32],
			height: 0x0102_0304,
			time: 0x1112_1314_1516_1718,
			body: [2; 32],
			state: [3; 32],
			statement: [4; 32],
			aux: [5; 32],
			mix: [6; 32],
			nonce: [7; 32],
		}
	}

	#[test]
	fn header_bytes() {
		// Each thing at its place, numbers the lowest byte first: and
		// back again.
		let header = header();
		let bytes = header.to_bytes();
		assert_eq!(bytes.len(), BYTES);
		assert_eq!(bytes[..32], [1; 32]);
		assert_eq!(bytes[32..36], [4, 3, 2, 1]);
		assert_eq!(
			bytes[36..44],
			[0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]
		);
		for (at, of) in [(44, 2), (76, 3), (108, 4), (140, 5), (172, 6), (204, 7)] {
			assert_eq!(bytes[at..at + 32], [of; 32]);
		}
		assert_eq!(Header::from_bytes(&bytes), header);
	}

	#[test]
	fn header_hashes() {
		let header = header();
		let (height, time) = (header.height.to_le_bytes(), header.time.to_le_bytes());
		let rest = hash_in(
			Domain::HeaderRest,
			&[&height, &time, &[2; 32], &[3; 32], &[5; 32]],
		);
		assert_eq!(header.rest(), rest);
		let work = hash_in(Domain::HeaderWork, &[&[1; 32], &[4; 32], &rest]);
		assert_eq!(header.work(), work);
		assert_eq!(
			header.id(),
			hash_in(Domain::Header, &[&work, &[7; 32], &[6; 32]])
		);
		// Every part of a header is in its id: and the nonce and the
		// mix are not in what the work is done on.
		let others = [
			Header {
				before: [9; 32],
				..header
			},
			Header {
				height: 9,
				..header
			},
			Header { time: 9, ..header },
			Header {
				body: [9; 32],
				..header
			},
			Header {
				state: [9; 32],
				..header
			},
			Header {
				statement: [9; 32],
				..header
			},
			Header {
				aux: [9; 32],
				..header
			},
		];
		for other in others {
			assert_ne!(other.work(), header.work());
			assert_ne!(other.id(), header.id());
		}
		for other in [
			Header {
				mix: [9; 32],
				..header
			},
			Header {
				nonce: [9; 32],
				..header
			},
		] {
			assert_eq!(other.work(), header.work());
			assert_ne!(other.id(), header.id());
		}
	}

	#[test]
	fn header_worked() {
		// A header whose mix is the work's has a result: and one with
		// any other mix has none.
		let mut header = Header {
			height: 3,
			..header()
		};
		assert_eq!(header.worked(&SMALL), None);
		let worked = work(&SMALL, 3, &header.work(), &header.nonce);
		header.mix = worked.mix;
		assert_eq!(header.worked(&SMALL), Some(worked.result));
		// The work is of the table of the header's height.
		header.height = 25;
		assert_eq!(header.worked(&SMALL), None);
	}
}
