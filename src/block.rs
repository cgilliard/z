//! The block type: what a block's proof shows that there is one of.
//! As built, that is the work of the header before the block's
//! ([`crate::work`]): what there is one of besides (what the block is
//! given, and how many of some things it may have) is held to by
//! whoever takes the proofs of the other types.
//!
//! # What is proven
//!
//! The tables of the work ([`crate::worked`]): the text and the cache,
//! the items that the work reads and their steps, and its mixing. And one row that
//! holds them to a header ([`crate::items`]): from what the header's
//! work was done on and its nonce, the seed; what was mixed from that
//! seed; and from the hash of that, the header's id. The proof states
//! the id, and which pairs of items the work picked among.
//!
//! So a header of that id has the mix that the work comes to, if the
//! pairs are those of its height ([`held`]). A header with another mix
//! has another id. Whether the result meets the header's target is no
//! part of this: a node sees to that, from the header.
//!
//! # Why the header before
//!
//! A block's proof is made beside the search for its own nonce, and
//! cannot wait for it. The newest header's work is checked by a node
//! as it is outside a proof, and is under the proof of the block
//! after.

use crate::circuit::Circuit;
use crate::compression;
use crate::hash::Digest;
use crate::header::Header;
use crate::items::{self, Item, Kind, Values};
use crate::payments::Filled;
use crate::work::{self, Params};
use crate::worked::{self, Work};

/// The circuits of every table that the block type is proven with, and
/// the programs of the text and of the cache: they are the same for
/// every block. The cache's table is of the text's circuit.
pub struct Circuits {
	pub text: Circuit,
	pub items: Circuit,
	pub steps: Circuit,
	pub mixing: Circuit,
	pub compressions: Circuit,
	pub worked: Item,
	pub program: Vec<u32>,
	pub cache: Vec<u32>,
}

impl Circuits {
	/// The circuits, for work of the kind that `params` says.
	pub fn new(params: &Params) -> Self {
		Self {
			text: worked::text(),
			items: worked::items(),
			steps: worked::steps(params.steps, params.log_cache),
			mixing: worked::mixing(params.reads),
			compressions: compression::circuit(),
			worked: Item::new(Kind::Worked),
			program: worked::program(),
			cache: worked::cache_program(params.log_cache),
		}
	}
}

/// What a proof of the block type states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Said {
	/// The id of the header whose work is shown.
	pub id: Digest,
	/// What left the pairs of items that the work picked among.
	pub mask: u32,
}

impl Said {
	/// As the public values of the table that states it.
	pub fn public(&self) -> Vec<u32> {
		let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
		self.id
			.chunks_exact(4)
			.map(word)
			.chain([self.mask])
			.collect()
	}
}

/// Whether what a proof of the block type states, `said`, is that the
/// header `before` was worked as work of the kind `params` is done:
/// it is that header's id, and the pairs are those of its height.
pub fn held(said: &Said, params: &Params, before: &Header) -> bool {
	said.id == before.id() && said.mask == params.mask_at(before.height)
}

/// The block type of one block, gathered: every row of every table
/// that it is proven with.
pub struct Block {
	pub work: Work,
	pub said: Said,
	/// The row that holds the work to the header.
	row: Values,
}

impl Block {
	/// The work of the header `before`, done again and gathered. The
	/// header's own mix is not looked at: if it is not what the work
	/// comes to, what is gathered is of no header that there is, and
	/// states another id than its.
	pub fn gather(params: &Params, before: &Header) -> Self {
		let (on, mask) = (before.work(), params.mask_at(before.height));
		let mut work = Work::new(*params);
		let mix = work.push(mask, &work::seed(&on, &before.nonce));
		let (row, public) = items::worked(&on, &before.nonce, mask, &mix, &mut work.asked);
		let said = Said {
			id: work::ended_id(&on, &before.nonce, &mix),
			mask,
		};
		debug_assert!(said.public() == public);
		Self { work, said, row }
	}

	/// The tables of the proof, but the one that hashes: the text, the
	/// cache, the items, their steps, the mixing, and the row that
	/// states the header.
	pub fn own<'a>(&self, circuits: &'a Circuits) -> Vec<Filled<'a>> {
		let mut text = Filled::new(&circuits.text, self.work.text());
		text.program = &circuits.program;
		let own = &circuits.worked;
		let mut own = Filled::new(&own.circuit, own.rows(std::slice::from_ref(&self.row), 0));
		own.public = self.said.public();
		let mut cache = Filled::new(&circuits.text, self.work.cache());
		cache.program = &circuits.cache;
		vec![
			text,
			cache,
			Filled::new(&circuits.items, self.work.items(&circuits.items)),
			Filled::new(&circuits.steps, self.work.steps(&circuits.steps)),
			Filled::new(&circuits.mixing, self.work.mixing(&circuits.mixing)),
			own,
		]
	}

	/// The tables of the proof: those, and the compressions.
	pub fn tables<'a>(&self, circuits: &'a Circuits) -> Vec<Filled<'a>> {
		let mut tables = self.own(circuits);
		let hashes = self.work.asked.rows(&circuits.compressions);
		tables.push(Filled::new(&circuits.compressions, hashes));
		tables
	}
}

#[cfg(test)]
mod test {
	use crate::argument::{Stated, commit_programs, prove, verify};
	use crate::block::{Block, Circuits, Said, held};
	use crate::circuit::{Table, balanced};
	use crate::commit::Params as Commitment;
	use crate::field::F;
	use crate::header::Header;
	use crate::payments::Filled;
	use crate::transcript::Transcript;
	use crate::work::{Params, work};
	use std::sync::OnceLock;

	/// Work that is quick.
	const SMALL: Params = Params {
		steps: 4,
		reads: 2,
		log_items: 6,
		log_most: 8,
		epoch: 10,
		log_cache: 6,
	};

	fn circuits() -> &'static Circuits {
		static MADE: OnceLock<Circuits> = OnceLock::new();
		MADE.get_or_init(|| Circuits::new(&SMALL))
	}

	/// A header that was worked, as work of the kind `params` is done.
	fn worked(params: &Params) -> Header {
		let mut header = Header {
			before: [1; 32],
			height: 12,
			time: 1_800_000_000,
			body: [2; 32],
			state: [3; 32],
			statement: [4; 32],
			aux: [5; 32],
			mix: [0; 32],
			nonce: [7; 32],
		};
		header.mix = work(params, header.height, &header.work(), &header.nonce).mix;
		header
	}

	/// Whether `tables` hold, and what they send is what they receive.
	fn holds(tables: &[Filled]) -> bool {
		let tables: Vec<Table> = tables.iter().map(Filled::table).collect();
		tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
	}

	#[test]
	fn block_worked() {
		// The work of a header, gathered: the tables hold, and state
		// the header's id and the pairs of its height.
		let header = worked(&SMALL);
		assert!(header.worked(&SMALL).is_some());
		let block = Block::gather(&SMALL, &header);
		assert_eq!(block.said.id, header.id());
		assert_eq!(block.said.mask, SMALL.mask_at(12));
		assert!(held(&block.said, &SMALL, &header));
		let circuits = circuits();
		let worked = &circuits.worked.circuit;
		assert_eq!((worked.log_cols, worked.constraints.len()), (7, 22));
		assert_eq!((worked.public_words, worked.public_sends.len()), (9, 1));
		// Five hashes: the seed, two for the mix and two for the id.
		assert_eq!((worked.sends.len(), worked.receives.len()), (5, 2));
		// And three for each item that the work reads.
		assert_eq!(block.work.asked.len(), 2 * 2 * 3 + 5);
		let tables = block.tables(circuits);
		assert_eq!(tables[5].public, block.said.public());
		assert!(holds(&tables));
		// It states that id and those pairs, and no others: with a
		// word of what it states other than it is, what the table
		// sends is no longer what its row receives. And no word of
		// the row can be other than it is: the row no longer holds,
		// or what it sends and receives is other than it was, which
		// the rest of the tables do not make up.
		let said = |table: &Filled| {
			let (sends, receives) = table.table().traffic();
			let numbers = |lists: Vec<Vec<F>>| -> Vec<Vec<u128>> {
				lists
					.iter()
					.map(|list| list.iter().map(|element| element.0).collect())
					.collect()
			};
			(numbers(sends), numbers(receives))
		};
		let mut own = block.tables(circuits).swap_remove(5);
		let before = said(&own);
		for word in [0, 7, 8] {
			own.public[word] ^= 1;
			assert_ne!(said(&own), before, "stated word {}", word);
			own.public[word] ^= 1;
		}
		for word in 0..circuits.worked.used() {
			own.words[word] ^= 1;
			let still = own.table().broken().is_none() && said(&own) == before;
			assert!(!still, "word {}", word);
			own.words[word] ^= 1;
		}
	}

	#[test]
	fn block_held() {
		// What is stated is of a header only if it is that header's
		// id, and the pairs are those of its height.
		let header = worked(&SMALL);
		let said = Block::gather(&SMALL, &header).said;
		assert!(held(&said, &SMALL, &header));
		assert!(!held(&Said { mask: 31, ..said }, &SMALL, &header));
		assert!(!held(
			&Said {
				id: [1; 32],
				..said
			},
			&SMALL,
			&header
		));
		// A header that holds another mix than its work comes to: the
		// work is gathered all the same, and is of another id.
		let false_mix = Header {
			mix: [9; 32],
			..header
		};
		assert_eq!(false_mix.worked(&SMALL), None);
		let gathered = Block::gather(&SMALL, &false_mix);
		assert_eq!(gathered.said, said);
		assert!(!held(&gathered.said, &SMALL, &false_mix));
		// One of another height's table, said to be of this one's.
		let later = Header {
			height: 25,
			..header
		};
		let said = Block::gather(&SMALL, &later).said;
		assert_eq!(said.mask, 127);
		assert!(!held(&Said { mask: 31, ..said }, &SMALL, &later));
	}

	#[test]
	#[ignore = "slow: proves the work of a header as the chain has it"]
	fn block_proven() {
		// The block type at the chain's size: proven, and taken for
		// what it states and for nothing else.
		let params = Params::MAIN;
		let header = worked(&params);
		let block = Block::gather(&params, &header);
		assert!(held(&block.said, &params, &header));
		assert_eq!(block.work.asked.len(), 3 * 128 + 5);
		let circuits = Circuits::new(&params);
		let tables = block.tables(&circuits);
		assert!(holds(&tables));
		let template = Commitment {
			variables: 0,
			log_rate: 1,
			arity: 2,
			last: 1,
			join: None,
			queries: 4,
			query_bits: 0,
			round_bits: 0,
		};
		let made: Vec<Table> = tables.iter().map(Filled::table).collect();
		let programs = commit_programs(&template, &made);
		let mut transcript = Transcript::new(b"block");
		let proof = prove(&template, &made, Some(&programs), &mut transcript);
		let root = programs.root();
		let takes = |said: &Said| {
			let public = said.public();
			let mut stated: Vec<Stated> = tables.iter().map(Filled::stated).collect();
			stated[5].public = &public;
			let mut transcript = Transcript::new(b"block");
			verify(&template, &stated, Some(&root), &proof, &mut transcript)
		};
		assert!(takes(&block.said));
		assert!(!takes(&Said {
			mask: block.said.mask ^ 1,
			..block.said
		}));
		assert!(!takes(&Said {
			id: [1; 32],
			..block.said
		}));
	}
}
