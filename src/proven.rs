//! A proof, as bytes: how one is written to be sent and kept, and read
//! back, and the level that the proofs of a chain's blocks are held
//! to.
//!
//! What a block's proof is of, and what holds it to the block, is for
//! the leaf to say ([`crate::leaf`]), and how the proofs of a chain's
//! blocks are made one is for the chain's proof ([`crate::chained`]).
//! Both are proofs of the one argument ([`crate::argument`]), and are
//! written as this says.

use crate::argument::{Part, Proof, Zero};
use crate::commit::Opening;
use crate::field::F;
use crate::hash::Digest;
use crate::product::{self, Level};

/// The level that the proofs of a chain's blocks are held to: how
/// unlikely a false one is to be taken, as a power of two.
pub const LEVEL: u32 = 124;

/// Bytes that are being written.
#[derive(Default)]
struct Writing(Vec<u8>);

impl Writing {
	/// How many things follow.
	fn count(&mut self, count: usize) {
		self.0.extend((count as u32).to_le_bytes());
	}

	fn elements(&mut self, elements: &[F]) {
		self.count(elements.len());
		elements
			.iter()
			.for_each(|element| self.0.extend(element.to_bytes()));
	}

	fn pairs(&mut self, pairs: &[[F; 2]]) {
		self.count(pairs.len());
		pairs
			.iter()
			.flatten()
			.for_each(|element| self.0.extend(element.to_bytes()));
	}

	fn hashes(&mut self, hashes: &[Digest]) {
		self.count(hashes.len());
		hashes.iter().for_each(|hash| self.0.extend(hash));
	}

	fn numbers(&mut self, numbers: &[u64]) {
		self.count(numbers.len());
		numbers
			.iter()
			.for_each(|number| self.0.extend(number.to_le_bytes()));
	}

	/// Whether a thing is there, and the thing if it is.
	fn maybe<T>(&mut self, thing: &Option<T>, write: impl FnOnce(&mut Self, &T)) {
		self.0.push(u8::from(thing.is_some()));
		if let Some(thing) = thing {
			write(self, thing);
		}
	}

	fn zero(&mut self, zero: &Zero) {
		self.pairs(&zero.rounds);
		zero.ends
			.iter()
			.for_each(|end| self.0.extend(end.to_bytes()));
	}
}

/// Bytes that are being read, from the first on.
struct Reading<'a>(&'a [u8]);

impl Reading<'_> {
	fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
		let (taken, rest) = self.0.split_at_checked(N)?;
		self.0 = rest;
		taken.try_into().ok()
	}

	/// How many things follow, each of `each` bytes at the least: no
	/// more than there are bytes for.
	fn count(&mut self, each: usize) -> Option<usize> {
		let count = u32::from_le_bytes(self.take()?) as usize;
		(count.checked_mul(each)? <= self.0.len()).then_some(count)
	}

	fn element(&mut self) -> Option<F> {
		Some(F::from_bytes(&self.take()?))
	}

	fn elements(&mut self) -> Option<Vec<F>> {
		(0..self.count(16)?).map(|_| self.element()).collect()
	}

	fn pairs(&mut self) -> Option<Vec<[F; 2]>> {
		(0..self.count(32)?)
			.map(|_| Some([self.element()?, self.element()?]))
			.collect()
	}

	fn hashes(&mut self) -> Option<Vec<Digest>> {
		(0..self.count(32)?).map(|_| self.take()).collect()
	}

	fn numbers(&mut self) -> Option<Vec<u64>> {
		(0..self.count(8)?)
			.map(|_| Some(u64::from_le_bytes(self.take()?)))
			.collect()
	}

	fn maybe<T>(&mut self, read: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
		match self.take()? {
			[0] => Some(None),
			[1] => Some(Some(read(self)?)),
			_ => None,
		}
	}

	fn zero(&mut self) -> Option<Zero> {
		Some(Zero {
			rounds: self.pairs()?,
			ends: [self.element()?, self.element()?, self.element()?],
		})
	}
}

/// Writes `proof` after what `w` has: each thing after another, a
/// number its lowest byte first, and before each run of things how
/// many there are, in four bytes.
fn written(w: &mut Writing, proof: &Proof) {
	w.0.extend(proof.root);
	w.numbers(&proof.nonces);
	w.count(proof.parts.len());
	for part in &proof.parts {
		w.maybe(&part.constraints, Writing::zero);
		w.maybe(&part.muls, Writing::zero);
		w.maybe(&part.bus, |w, bus| {
			w.elements(&bus.products);
			w.count(bus.levels.len());
			for level in &bus.levels {
				w.pairs(&level.rounds);
				w.pairs(&level.ends);
			}
		});
		w.pairs(&part.row_rounds);
		w.elements(&part.row_ends);
		w.pairs(&part.bit_rounds);
		w.elements(&[part.bit_end]);
		w.pairs(&part.program_rounds);
		w.elements(&[part.program_end]);
		w.elements(&part.sums);
		w.elements(&part.program_sums);
	}
	w.pairs(&proof.point_rounds);
	w.elements(&proof.values);
	let opening = &proof.opening;
	w.elements(&opening.rounds);
	w.numbers(&opening.nonces);
	w.hashes(&opening.roots);
	w.elements(&opening.last);
	w.count(opening.leaves.len());
	opening.leaves.iter().for_each(|leaves| w.elements(leaves));
	w.count(opening.paths.len());
	opening.paths.iter().for_each(|path| w.hashes(path));
	w.elements(&opening.joined);
	w.hashes(&opening.joined_path);
}

/// The proof that `r` has next: none, if what is there is not one as
/// it is written.
fn read(r: &mut Reading) -> Option<Proof> {
	let (root, nonces) = (r.take()?, r.numbers()?);
	let one = |r: &mut Reading| -> Option<F> {
		match r.elements()?[..] {
			[one] => Some(one),
			_ => None,
		}
	};
	let part = |r: &mut Reading| -> Option<Part> {
		let (constraints, muls) = (r.maybe(Reading::zero)?, r.maybe(Reading::zero)?);
		let bus = r.maybe(|r| {
			let products = r.elements()?;
			let level = |r: &mut Reading| {
				Some(Level {
					rounds: r.pairs()?,
					ends: r.pairs()?,
				})
			};
			let levels = (0..r.count(8)?).map(|_| level(r)).collect::<Option<_>>()?;
			Some(product::Proof { products, levels })
		})?;
		Some(Part {
			constraints,
			muls,
			bus,
			row_rounds: r.pairs()?,
			row_ends: r.elements()?,
			bit_rounds: r.pairs()?,
			bit_end: one(r)?,
			program_rounds: r.pairs()?,
			program_end: one(r)?,
			sums: r.elements()?,
			program_sums: r.elements()?,
		})
	};
	let parts = (0..r.count(8)?).map(|_| part(r)).collect::<Option<_>>()?;
	let (point_rounds, values) = (r.pairs()?, r.elements()?);
	let opening = Opening {
		rounds: r.elements()?,
		nonces: r.numbers()?,
		roots: r.hashes()?,
		last: r.elements()?,
		leaves: (0..r.count(4)?)
			.map(|_| r.elements())
			.collect::<Option<_>>()?,
		paths: (0..r.count(4)?)
			.map(|_| r.hashes())
			.collect::<Option<_>>()?,
		joined: r.elements()?,
		joined_path: r.hashes()?,
	};
	Some(Proof {
		root,
		nonces,
		parts,
		point_rounds,
		values,
		opening,
	})
}

/// A proof as it is sent and kept: each thing after another, a number
/// its lowest byte first, and before each run of things how many there
/// are, in four bytes.
pub fn to_bytes(proof: &Proof) -> Vec<u8> {
	let mut w = Writing::default();
	written(&mut w, proof);
	w.0
}

/// The proof that `bytes` are: none, if they are not one as it is
/// written, to the last byte.
pub fn from_bytes(bytes: &[u8]) -> Option<Proof> {
	let mut r = Reading(bytes);
	let proof = read(&mut r)?;
	r.0.is_empty().then_some(proof)
}

#[cfg(test)]
mod test {
	use crate::argument::{Part, Proof, Zero};
	use crate::commit::Opening;
	use crate::field::F;
	use crate::product::{self, Level};
	use crate::proven::{from_bytes, to_bytes};

	#[test]
	fn proven_fuzz() {
		// A proof as bytes, and a great many things that are nearly
		// one: nothing that is read brings the node to a stop, however
		// many things it says it has, and what is read is written as
		// the bytes that it was read from.
		let f = |of: u128| F(of << 100 | of);
		let part = Part {
			constraints: Some(Zero {
				rounds: vec![[f(1), f(2)]],
				ends: [f(5), f(6), f(7)],
			}),
			bus: Some(product::Proof {
				products: vec![f(14)],
				levels: vec![Level::default()],
			}),
			row_rounds: vec![[f(15), f(16)]],
			row_ends: vec![f(17)],
			sums: vec![f(23); 2],
			..Part::default()
		};
		let proof = Proof {
			root: [8; 32],
			nonces: vec![1, u64::MAX],
			parts: vec![part, Part::default()],
			point_rounds: vec![[f(24), f(25)]],
			values: vec![f(26)],
			opening: Opening {
				rounds: vec![f(27)],
				nonces: vec![9],
				roots: vec![[9; 32]],
				last: vec![f(29)],
				leaves: vec![vec![f(30)], vec![]],
				paths: vec![vec![[11; 32]], vec![]],
				joined: vec![f(32)],
				joined_path: vec![[14; 32]],
			},
		};
		let samples = [to_bytes(&proof), to_bytes(&Proof::default())];
		let read = crate::testing::fuzz_decoder("proven::from_bytes", &samples, 20_000, |bytes| {
			Some(Some(to_bytes(&from_bytes(bytes)?)))
		});
		assert!(read > 0);
	}

	#[test]
	fn proven_bytes() {
		// A proof is read back as it was written, whatever is in it:
		// and bytes that are not one, cut short anywhere or with more
		// after, are none.
		let f = |of: u128| F(of << 100 | of);
		let zero = Zero {
			rounds: vec![[f(1), f(2)], [f(3), f(4)]],
			ends: [f(5), f(6), f(7)],
		};
		let level = Level {
			rounds: vec![[f(8), f(9)]],
			ends: vec![[f(10), f(11)], [f(12), f(13)]],
		};
		let part = Part {
			constraints: Some(zero.clone()),
			muls: None,
			bus: Some(product::Proof {
				products: vec![f(14)],
				levels: vec![level.clone(), Level::default()],
			}),
			row_rounds: vec![[f(15), f(16)]],
			row_ends: vec![f(17), f(18)],
			bit_rounds: vec![],
			bit_end: f(19),
			program_rounds: vec![[f(20), f(21)]],
			program_end: f(22),
			sums: vec![f(23); 3],
			program_sums: vec![],
		};
		let proof = Proof {
			root: [8; 32],
			nonces: vec![1, u64::MAX],
			parts: vec![part, Part::default()],
			point_rounds: vec![[f(24), f(25)]],
			values: vec![f(26)],
			opening: Opening {
				rounds: vec![f(27), f(28)],
				nonces: vec![9],
				roots: vec![[9; 32], [10; 32]],
				last: vec![f(29)],
				leaves: vec![vec![f(30), f(31)], vec![]],
				paths: vec![vec![[11; 32]], vec![], vec![[12; 32], [13; 32]]],
				joined: vec![f(32)],
				joined_path: vec![[14; 32]],
			},
		};
		let bytes = to_bytes(&proof);
		assert_eq!(from_bytes(&bytes).as_ref(), Some(&proof));
		for len in 0..bytes.len() {
			assert_eq!(from_bytes(&bytes[..len]), None, "{} bytes", len);
		}
		assert_eq!(from_bytes(&[&bytes[..], &[0]].concat()), None);
		// One with nothing in it.
		let none = Proof::default();
		assert_eq!(from_bytes(&to_bytes(&none)), Some(none));
		// A count of more things than there are bytes for.
		let mut other = bytes.clone();
		other[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
		assert_eq!(from_bytes(&other), None);
	}
}
