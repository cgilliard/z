//! The block type: the tables of the work of the header before a
//! block's ([`crate::work`]), which a block's proof shows with the rest
//! of the block ([`crate::leaf`]).
//!
//! The tables are those of the work ([`crate::worked`]): the text and
//! the cache, the items that the work reads and their steps, and its
//! mixing. What holds them to a header is the root of a block's proof
//! ([`crate::items`]): from what the header's work was done on and its
//! nonce, the seed; what was mixed from that seed; and from the hash of
//! that, the header's id.
//!
//! # Why the header before
//!
//! A block's proof is made beside the search for its own nonce, and
//! cannot wait for it. The newest header's work is checked by a node
//! as it is outside a proof, and is under the proof of the block
//! after.

use crate::circuit::Circuit;
use crate::work::Params;
use crate::worked;

/// The circuits of every table of the work, and the programs of the
/// text and of the cache: they are the same for every block. The
/// cache's table is of the text's circuit.
pub struct Circuits {
	pub text: Circuit,
	pub items: Circuit,
	pub steps: Circuit,
	pub mixing: Circuit,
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
			program: worked::program(),
			cache: worked::cache_program(params.log_cache),
		}
	}
}
