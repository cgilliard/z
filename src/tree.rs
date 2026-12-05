//! A tree of hashes over places that are mostly empty: the tree of the
//! chain's outputs, by their positions, and of its names, by their
//! keys.
//!
//! The tree has a fixed number of levels, and so a leaf for every
//! place that so many bits can say: `2^41` for the outputs, `2^128` for
//! the names. Nearly all are empty. An empty leaf is 32 bytes of
//! nothing, and a node is the hash of the two under it, in the tree's
//! own domain ([`crate::hash`]): so a part of the tree with nothing in
//! it has a hash that goes by its height alone, and only what leads to
//! a leaf that is there has to be kept.
//!
//! A place's bits say the way up from its leaf, the lowest first: at
//! each level, a bit that is nothing says that the hash from below is
//! the first of the two, and a bit that is one, the second. The hashes
//! beside the way, with the leaf and the place, are enough to make the
//! root ([`climb`]): which is how a leaf is shown to be in a tree, and
//! how the root is made anew when one leaf is changed, with no other
//! part of the tree to hand.
//!
//! This is the tree as it is in memory, for whoever proves and for the
//! tests. How a node keeps one is another matter.

use crate::hash::{Digest, Domain, hash_in};
use std::collections::BTreeMap;

/// A leaf that is not there.
pub const EMPTY: Digest = [0; 32];

/// The most levels that a tree has: a place is no more than 128 bits.
pub const HEIGHT_MOST: usize = 128;

/// The hash of a node over `left` and `right`, in a tree whose domain
/// is `domain`.
pub fn node(domain: Domain, left: &Digest, right: &Digest) -> Digest {
	hash_in(domain, &[left, right])
}

/// The root that the way up from `leaf` at `place` comes to, when
/// `beside` are the hashes beside the way, the lowest first.
pub fn climb(domain: Domain, leaf: &Digest, place: u128, beside: &[Digest]) -> Digest {
	let mut below = *leaf;
	for (level, other) in beside.iter().enumerate() {
		below = match place >> level & 1 {
			0 => node(domain, &below, other),
			_ => node(domain, other, &below),
		};
	}
	below
}

/// A tree, kept as the hashes of its parts that are not empty.
#[derive(Clone, Debug)]
pub struct Tree {
	height: usize,
	domain: Domain,
	/// The hash of each part that is not empty: by its level, a leaf's
	/// being nothing, and by its place among the parts of that level.
	parts: BTreeMap<(usize, u128), Digest>,
	/// The hash of an empty part of each height.
	empty: Vec<Digest>,
}

impl Tree {
	/// A tree of `height` levels, all of whose leaves are empty, with
	/// nodes hashed in `domain`.
	pub fn new(height: usize, domain: Domain) -> Self {
		assert!(height <= HEIGHT_MOST, "more levels than a place has bits");
		let mut empty = vec![EMPTY];
		for level in 0..height {
			empty.push(node(domain, &empty[level], &empty[level]));
		}
		Self {
			height,
			domain,
			parts: BTreeMap::new(),
			empty,
		}
	}

	/// How many levels the tree has.
	pub fn height(&self) -> usize {
		self.height
	}

	/// The domain that its nodes are hashed in.
	pub fn domain(&self) -> Domain {
		self.domain
	}

	/// The hash of the part at `place` of the level `level`.
	fn part(&self, level: usize, place: u128) -> Digest {
		let kept = self.parts.get(&(level, place));
		kept.copied().unwrap_or(self.empty[level])
	}

	/// Whether the tree has the place `place`.
	fn has(&self, place: u128) -> bool {
		self.height == HEIGHT_MOST || place >> self.height == 0
	}

	/// The root: the hash of the whole tree.
	pub fn root(&self) -> Digest {
		self.part(self.height, 0)
	}

	/// The leaf at `place`: [`EMPTY`], if none is there.
	pub fn leaf(&self, place: u128) -> Digest {
		assert!(self.has(place), "a place that the tree has not");
		self.part(0, place)
	}

	/// The hashes beside the way up from the leaf at `place`, the
	/// lowest first.
	pub fn beside(&self, place: u128) -> Vec<Digest> {
		assert!(self.has(place), "a place that the tree has not");
		let other = |level: usize| self.part(level, (place >> level) ^ 1);
		(0..self.height).map(other).collect()
	}

	/// Puts `leaf` at `place`, in the stead of what was there: an empty
	/// one takes a leaf out.
	pub fn put(&mut self, place: u128, leaf: Digest) {
		assert!(self.has(place), "a place that the tree has not");
		let mut below = leaf;
		for level in 0..=self.height {
			let at = if level == HEIGHT_MOST {
				0
			} else {
				place >> level
			};
			// What is empty is not kept.
			match below == self.empty[level] {
				true => self.parts.remove(&(level, at)),
				false => self.parts.insert((level, at), below),
			};
			if level < self.height {
				let other = self.part(level, at ^ 1);
				below = match at & 1 {
					0 => node(self.domain, &below, &other),
					_ => node(self.domain, &other, &below),
				};
			}
		}
	}

	/// How many hashes are kept: nothing, for a tree with no leaf.
	pub fn kept(&self) -> usize {
		self.parts.len()
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Domain;
	use crate::tree::{EMPTY, Tree, climb, node};

	#[test]
	fn tree_empty() {
		// A tree with no leaf is the hash of nothing, as many levels
		// up as it has: and nothing of it is kept.
		for height in [0, 1, 5, 41, 128] {
			let tree = Tree::new(height, Domain::Outputs);
			let mut root = EMPTY;
			for _ in 0..height {
				root = node(Domain::Outputs, &root, &root);
			}
			assert_eq!(tree.root(), root, "{} levels", height);
			assert_eq!((tree.kept(), tree.height()), (0, height));
			assert_eq!(tree.leaf(0), EMPTY);
			assert_eq!(tree.beside(0).len(), height);
			assert_eq!(climb(Domain::Outputs, &EMPTY, 0, &tree.beside(0)), root);
		}
		// The domain is in every hash.
		let (outputs, names) = (Tree::new(3, Domain::Outputs), Tree::new(3, Domain::Names));
		assert_ne!(outputs.root(), names.root());
		assert_eq!(names.domain(), Domain::Names);
	}

	#[test]
	fn tree_leaves() {
		// Leaves put in, each found by its way up: and taken out, the
		// tree is as it was.
		for (height, places) in [
			(3, vec![0u128, 5, 7]),
			(41, vec![1, 1 << 40, (1 << 41) - 1]),
			(128, vec![3, 1 << 127, u128::MAX]),
		] {
			let mut tree = Tree::new(height, Domain::Names);
			let empty = tree.root();
			let mut roots = vec![empty];
			for (at, place) in places.iter().enumerate() {
				let leaf = [at as u8 + 1; 32];
				// The way up from the empty place comes to the root as
				// it is, and from the leaf to the root as it is then.
				let beside = tree.beside(*place);
				assert_eq!(climb(Domain::Names, &EMPTY, *place, &beside), tree.root());
				tree.put(*place, leaf);
				assert_eq!(climb(Domain::Names, &leaf, *place, &beside), tree.root());
				assert_eq!(tree.leaf(*place), leaf);
				assert!(!roots.contains(&tree.root()));
				roots.push(tree.root());
			}
			// Each is still found, by a way that the others are beside.
			for (at, place) in places.iter().enumerate() {
				let leaf = [at as u8 + 1; 32];
				assert_eq!(
					climb(Domain::Names, &leaf, *place, &tree.beside(*place)),
					tree.root()
				);
				// And not at another place, nor as another leaf.
				let other = climb(Domain::Names, &leaf, *place ^ 1, &tree.beside(*place));
				assert_ne!(other, tree.root());
				let other = climb(Domain::Names, &[9; 32], *place, &tree.beside(*place));
				assert_ne!(other, tree.root());
			}
			// Taken out in another order, the roots go back the way
			// that they came where the order is the same, and to the
			// empty tree in any.
			for place in places.iter().rev() {
				assert_eq!(tree.root(), roots.pop().unwrap());
				tree.put(*place, EMPTY);
			}
			assert_eq!((tree.root(), tree.kept()), (empty, 0));
		}
	}

	#[test]
	fn tree_order() {
		// The same leaves, however they came to be there, are the same
		// tree.
		let leaves: Vec<(u128, [u8; 32])> = (0..20u8)
			.map(|at| (u128::from(at) * 977 % 512, [at + 1; 32]))
			.collect();
		let mut forward = Tree::new(9, Domain::Outputs);
		let mut backward = Tree::new(9, Domain::Outputs);
		for (place, leaf) in &leaves {
			forward.put(*place, *leaf);
		}
		for (place, leaf) in leaves.iter().rev() {
			backward.put(*place, [0xee; 32]);
			backward.put(*place, *leaf);
		}
		assert_eq!(forward.root(), backward.root());
		assert_eq!(forward.kept(), backward.kept());
	}

	#[test]
	#[should_panic(expected = "a place that the tree has not")]
	fn tree_no_place() {
		Tree::new(3, Domain::Outputs).put(8, [1; 32]);
	}

	#[test]
	#[should_panic(expected = "a place that the tree has not")]
	fn tree_no_leaf() {
		Tree::new(3, Domain::Outputs).leaf(8);
	}

	#[test]
	#[should_panic(expected = "a place that the tree has not")]
	fn tree_no_way() {
		Tree::new(3, Domain::Outputs).beside(8);
	}

	#[test]
	#[should_panic(expected = "more levels than a place has bits")]
	fn tree_too_high() {
		Tree::new(129, Domain::Outputs);
	}
}
