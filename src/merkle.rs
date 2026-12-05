//! Trees of hashes over a word, by which a word is committed to in one
//! hash and any few of its entries are then shown to be its entries
//! (Merkle's).
//!
//! The entries of a word are taken some at a time, each lot a leaf:
//! as many to a leaf as are always looked at together, so that to show
//! one is to show them all. A leaf's hash is the hash of its entries
//! in the domain of leaves; a node's is the hash of the two hashes
//! under it in the domain of nodes ([`crate::hash`]). So nothing that
//! is a node can be passed off as a leaf, nor a leaf as a node. There
//! are a power of two of leaves, and the hash at the top is the root:
//! to give it is to be held to every entry.
//!
//! # Showing leaves
//!
//! A leaf is shown to be of a root by the hashes that are beside the
//! way up from it, one at each level, the lowest first: with each the
//! hash above is made, and the last made must be the root. Several
//! leaves are shown together ([`Tree::open`]), and then a hash that
//! can be made from what is already shown is not given: where two
//! ways up meet, or two leaves are side by side, each is what the
//! other wants. What is given is in the order that whoever checks
//! comes to want it ([`verify`]): level by level from the leaves, and
//! along a level from the first.
//!
//! # What it costs a circuit
//!
//! A node is two hashes, which is one block: one use of the function
//! that BLAKE3 is made of. A leaf is no more than a chunk
//! ([`LEAF_MOST`] entries), so it is a chain of that function with no
//! tree of its own, a use for each four entries.
//!
//! # Memory
//!
//! A tree here is the prover's: it has every level, twice as many
//! hashes as there are leaves. Whoever checks keeps none: what it is
//! given is hashed where it lies.

use crate::field::F;
use crate::hash::{Digest, Domain, hash_elements, hash_in};
use crate::par;

/// The most entries that a leaf has: as many as, by their bytes, are
/// one chunk of BLAKE3.
pub const LEAF_MOST: usize = 1024 / F::BYTES;

/// The hash of the leaf whose entries are `entries`.
pub fn leaf(entries: &[F]) -> Digest {
	hash_elements(Domain::Leaf, entries)
}

/// The hash of the node over `left` and `right`.
pub fn node(left: &Digest, right: &Digest) -> Digest {
	hash_in(Domain::Node, &[left, right])
}

/// The hashes one level up from `level`, where `given` has what is not
/// to be made from the level itself: for each hash there, in order,
/// the one beside it, unless that is the next in the level. `level`
/// has the place of each hash with it, the places rising. There is
/// nothing if `given` runs out.
fn up(
	level: &[(usize, Digest)],
	given: &mut impl Iterator<Item = Digest>,
) -> Option<Vec<(usize, Digest)>> {
	let mut above = Vec::with_capacity(level.len());
	let mut rest = level;
	while let [(place, hash), after @ ..] = rest {
		rest = after;
		let over = if place % 2 == 1 {
			// It is on the right, and what is on its left was not here,
			// or this would have been taken with it.
			node(&given.next()?, hash)
		} else if let [(next, beside), after @ ..] = rest
			&& *next == place + 1
		{
			rest = after;
			node(hash, beside)
		} else {
			node(hash, &given.next()?)
		};
		above.push((place / 2, over));
	}
	Some(above)
}

/// Whether the leaves `leaves` are of the tree of `2^height` leaves
/// whose root is `root`, by the hashes `given`. Each leaf is its place
/// and its hash, and the places must rise, none twice. `given` must be
/// what [`Tree::open`] gives for those places and no more: a hash too
/// many is refused as one too few is. Nothing that is given here can
/// make it fail otherwise than by saying no.
pub fn verify(root: &Digest, height: usize, leaves: &[(usize, Digest)], given: &[Digest]) -> bool {
	let rising = leaves.windows(2).all(|two| two[0].0 < two[1].0);
	let within = height < usize::BITS as usize
		&& leaves.last().is_some_and(|(place, _)| place >> height == 0);
	if !rising || !within {
		return false;
	}
	let mut given = given.iter().copied();
	let mut level = leaves.to_vec();
	for _ in 0..height {
		match up(&level, &mut given) {
			Some(above) => level = above,
			None => return false,
		}
	}
	// The places rose, so those above them did, each by one at most:
	// and at the top there is one place.
	given.next().is_none() && level[0].1 == *root
}

/// For each of the leaves `leaves`, all the hashes beside its way up a
/// tree of `2^height` leaves, the lowest first: worked out from the
/// hashes `given`, which show the leaves together and leave out what
/// their ways share ([`Tree::open`]). It is for whoever has such a
/// showing and wants each leaf's own. There is nothing if `given` runs
/// out: whether the leaves are of any tree is not looked at.
pub fn paths(
	height: usize,
	leaves: &[(usize, Digest)],
	given: &[Digest],
) -> Option<Vec<Vec<Digest>>> {
	let mut paths = vec![Vec::with_capacity(height); leaves.len()];
	let mut given = given.iter().copied();
	// The hashes of a level, each with the leaves that are under it:
	// some that lie together among the leaves.
	let mut level: Vec<(usize, Digest, std::ops::Range<usize>)> = Vec::with_capacity(leaves.len());
	for (at, (place, hash)) in leaves.iter().enumerate() {
		level.push((*place, *hash, at..at + 1));
	}
	for _ in 0..height {
		let mut above = Vec::with_capacity(level.len());
		let mut rest = &level[..];
		while let [(place, hash, under), after @ ..] = rest {
			rest = after;
			let mut under = under.clone();
			let over = match rest {
				[(next, beside, others), after @ ..] if place % 2 == 0 && *next == place + 1 => {
					// Two that are side by side are each beside the
					// other's way.
					rest = after;
					under.clone().for_each(|leaf| paths[leaf].push(*beside));
					others.clone().for_each(|leaf| paths[leaf].push(*hash));
					under.end = others.end;
					node(hash, beside)
				}
				_ => {
					let beside = given.next()?;
					under.clone().for_each(|leaf| paths[leaf].push(beside));
					match place % 2 {
						0 => node(hash, &beside),
						_ => node(&beside, hash),
					}
				}
			};
			above.push((place / 2, over, under));
		}
		level = above;
	}
	Some(paths)
}

/// How few hashes a thread is begun for, when a tree is made.
const HASHES: usize = 256;

/// The tree over a word: every hash of it, as its maker keeps it.
pub struct Tree {
	/// The hashes of the leaves, then those of the nodes over them, and
	/// so on up to the root, which is alone in the last.
	levels: Vec<Vec<Digest>>,
}

impl Tree {
	/// The tree over `word`, `leaf_len` entries to a leaf.
	pub fn new(word: &[F], leaf_len: usize) -> Self {
		assert!(
			(1..=LEAF_MOST).contains(&leaf_len),
			"no leaf of that length"
		);
		assert!(
			word.len().is_multiple_of(leaf_len),
			"a word that is not whole leaves"
		);
		assert!(
			(word.len() / leaf_len).is_power_of_two(),
			"leaves that make no tree"
		);
		// A thread for some hundreds of hashes, and no fewer.
		let of = |at: usize| leaf(&word[leaf_len * at..leaf_len * (at + 1)]);
		let mut levels = vec![par::made(word.len() / leaf_len, HASHES, of)];
		while levels[levels.len() - 1].len() > 1 {
			let under = &levels[levels.len() - 1];
			let over = |at: usize| node(&under[2 * at], &under[2 * at + 1]);
			let over = par::made(under.len() / 2, HASHES, over);
			levels.push(over);
		}
		Self { levels }
	}

	/// How many levels of nodes there are over the leaves: there are
	/// `2^height` leaves.
	pub fn height(&self) -> usize {
		self.levels.len() - 1
	}

	/// The root: what is given to be held to the word.
	pub fn root(&self) -> Digest {
		self.levels[self.height()][0]
	}

	/// What shows the leaves at `places` to be of this tree, to whoever
	/// has their entries and the root ([`verify`]). The places must
	/// rise, none twice.
	pub fn open(&self, places: &[usize]) -> Vec<Digest> {
		assert!(
			places.windows(2).all(|two| two[0] < two[1]),
			"places that do not rise"
		);
		let last = places.last().expect("no leaf to show");
		assert!(last >> self.height() == 0, "a leaf that the tree has not");
		let mut given = Vec::new();
		let mut level: Vec<(usize, Digest)> =
			places.iter().map(|p| (*p, self.levels[0][*p])).collect();
		for hashes in &self.levels[..self.height()] {
			// What is wanted at this level is what is beside each place
			// that has nothing beside it among the places.
			let mut wanted = Vec::new();
			let mut rest = &level[..];
			while let [(place, _), after @ ..] = rest {
				rest = after;
				match rest {
					[(next, _), after @ ..] if place % 2 == 0 && *next == place + 1 => rest = after,
					_ => wanted.push(hashes[place ^ 1]),
				}
			}
			level = up(&level, &mut wanted.iter().copied()).expect("all that is wanted is there");
			given.extend(wanted);
		}
		given
	}
}

#[cfg(test)]
mod test {
	use crate::blake3;
	use crate::field::F;
	use crate::hash::{Digest, Domain};
	use crate::merkle::{LEAF_MOST, Tree, leaf, node, paths, verify};
	use crate::testing::elements;

	/// The root of the tree over the leaves whose hashes are `leaves`,
	/// by halves: the node over the roots of the two halves.
	fn root_of(leaves: &[Digest]) -> Digest {
		match leaves.len() {
			1 => leaves[0],
			len => {
				let (left, right) = leaves.split_at(len / 2);
				node(&root_of(left), &root_of(right))
			}
		}
	}

	/// A word of `2^height` leaves of `leaf_len` entries, its tree, and
	/// the hashes of its leaves.
	fn tree_of(height: usize, leaf_len: usize) -> (Vec<F>, Tree, Vec<Digest>) {
		let word = elements((height * 8 + leaf_len) as u8, leaf_len << height);
		let leaves = word.chunks(leaf_len).map(leaf).collect();
		let tree = Tree::new(&word, leaf_len);
		(word, tree, leaves)
	}

	/// The leaves of `leaves` at the places that are the bits of
	/// `which`.
	fn chosen(leaves: &[Digest], which: usize) -> Vec<(usize, Digest)> {
		let places = (0..leaves.len()).filter(|place| which >> place & 1 == 1);
		places.map(|place| (place, leaves[place])).collect()
	}

	#[test]
	fn merkle_hashes() {
		// A leaf is the hash of its entries' bytes in the domain of
		// leaves: a node, of two hashes in the domain of nodes.
		let entries = elements(1, 4);
		let bytes: Vec<u8> = entries.iter().flat_map(|e| e.to_bytes()).collect();
		let of_leaf = blake3::keyed_hash(&Domain::Leaf.key(), &bytes);
		assert_eq!(leaf(&entries), of_leaf);
		let (left, right) = ([1u8; 32], [2u8; 32]);
		let both = [left, right].concat();
		assert_eq!(
			node(&left, &right),
			blake3::keyed_hash(&Domain::Node.key(), &both)
		);
		assert_ne!(node(&left, &right), node(&right, &left));
		// Four entries are as many bytes as two hashes: the same bytes
		// are one thing as a leaf and another as a node.
		let (left, right): (Digest, Digest) = (
			bytes[..32].try_into().unwrap(),
			bytes[32..].try_into().unwrap(),
		);
		assert_ne!(node(&left, &right), of_leaf);
		// The most that a leaf has is one chunk.
		assert_eq!(LEAF_MOST * F::BYTES, 1024);
	}

	#[test]
	fn merkle_root() {
		for (height, leaf_len) in [
			(0, 1),
			(0, 16),
			(1, 2),
			(3, 1),
			(4, 4),
			(5, 16),
			(2, LEAF_MOST),
		] {
			let (_, tree, leaves) = tree_of(height, leaf_len);
			assert_eq!(tree.height(), height);
			assert_eq!(tree.root(), root_of(&leaves), "height {}", height);
		}
		// Of one leaf the root is the leaf, and nothing more shows it.
		let (_, alone, leaves) = tree_of(0, 4);
		assert_eq!(alone.root(), leaves[0]);
		assert!(alone.open(&[0]).is_empty());
		assert!(verify(&alone.root(), 0, &[(0, leaves[0])], &[]));
	}

	#[test]
	fn merkle_one_leaf() {
		// A leaf by itself is shown by a hash at each level, the ones
		// beside its way up.
		for height in 1..6 {
			let (_, tree, leaves) = tree_of(height, 2);
			let root = tree.root();
			for place in 0..leaves.len() {
				let given = tree.open(&[place]);
				assert_eq!(given.len(), height);
				assert_eq!(given[0], leaves[place ^ 1]);
				assert!(verify(&root, height, &[(place, leaves[place])], &given));
				// It is not shown to be at another place, nor another
				// leaf at its place.
				let other = (place + 1) % leaves.len();
				assert!(!verify(&root, height, &[(other, leaves[place])], &given));
				assert!(!verify(&root, height, &[(place, leaves[other])], &given));
			}
		}
	}

	#[test]
	fn merkle_any_leaves() {
		// Every choice of leaves of a tree of eight.
		let (_, tree, leaves) = tree_of(3, 4);
		let root = tree.root();
		for which in 1..1usize << 8 {
			let shown = chosen(&leaves, which);
			let places: Vec<usize> = shown.iter().map(|(place, _)| *place).collect();
			let given = tree.open(&places);
			assert!(verify(&root, 3, &shown, &given), "{:b}", which);
			// Never more than each by itself would want, and fewer
			// wherever two of them meet.
			assert!(given.len() <= 3 * shown.len() - (shown.len() - 1));
			// And no hash that is given can be another.
			for at in 0..given.len() {
				let mut altered = given.clone();
				altered[at][0] ^= 1;
				assert!(!verify(&root, 3, &shown, &altered), "{:b} {}", which, at);
			}
		}
		// All of them want nothing: two side by side, one hash fewer at
		// the bottom and the same way up after.
		let all = chosen(&leaves, (1 << 8) - 1);
		assert!(tree.open(&[0, 1, 2, 3, 4, 5, 6, 7]).is_empty());
		assert!(verify(&root, 3, &all, &[]));
		assert_eq!(tree.open(&[2, 3]), tree.open(&[2])[1..]);

		// And some choices of the leaves of a taller one.
		let (_, tree, leaves) = tree_of(6, 2);
		let root = tree.root();
		for seed in 0..40usize {
			let which = (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
			let shown = chosen(&leaves, which);
			let places: Vec<usize> = shown.iter().map(|(place, _)| *place).collect();
			assert!(verify(&root, 6, &shown, &tree.open(&places)), "{:b}", which);
		}
	}

	#[test]
	fn merkle_paths() {
		// From what shows some leaves together, each leaf's own way up
		// is what would show it by itself.
		let (_, tree, leaves) = tree_of(4, 2);
		for which in [
			0b1,
			0b1000_0000_0000_0001,
			0b0110_0000_1100_0011,
			0xffff,
			0x8421,
			0x00f0,
		] {
			let shown = chosen(&leaves, which);
			let places: Vec<usize> = shown.iter().map(|(place, _)| *place).collect();
			let each = paths(4, &shown, &tree.open(&places)).unwrap();
			assert_eq!(each.len(), shown.len());
			for ((place, hash), own) in shown.iter().zip(&each) {
				assert_eq!(own, &tree.open(&[*place]), "{:b} {}", which, place);
				assert!(verify(&tree.root(), 4, &[(*place, *hash)], own));
			}
		}
		// With too few hashes given, there is nothing: and of a tree of
		// one leaf, the way up is no hashes.
		let shown = chosen(&leaves, 0b101);
		let given = tree.open(&[0, 2]);
		assert!(paths(4, &shown, &given[..given.len() - 1]).is_none());
		assert_eq!(paths(0, &shown[..1], &[]), Some(vec![vec![]]));
		assert_eq!(paths(3, &[], &[]), Some(vec![]));
	}

	#[test]
	fn merkle_order() {
		// What is given is in the order that it is wanted: level by
		// level, and along each.
		let (_, tree, leaves) = tree_of(3, 1);
		let over = |a: usize| node(&leaves[a], &leaves[a + 1]);
		let top = |a: usize| node(&over(a), &over(a + 2));
		assert_eq!(tree.open(&[5]), [leaves[4], over(6), top(0)]);
		assert_eq!(tree.open(&[0, 5]), [leaves[1], leaves[4], over(2), over(6)]);
		assert_eq!(
			tree.open(&[1, 2, 7]),
			[leaves[0], leaves[3], leaves[6], over(4)]
		);
	}

	#[test]
	fn merkle_refused() {
		let (_, tree, leaves) = tree_of(3, 4);
		let root = tree.root();
		let shown = chosen(&leaves, 0b0010_0110);
		let given = tree.open(&[1, 2, 5]);
		assert!(verify(&root, 3, &shown, &given));
		// A hash too few, or too many.
		assert!(!verify(&root, 3, &shown, &given[..given.len() - 1]));
		assert!(!verify(
			&root,
			3,
			&shown,
			&[&given[..], &[[0; 32]]].concat()
		));
		assert!(!verify(&root, 3, &shown, &[]));
		// Another root, another leaf, or a tree of another height.
		assert!(!verify(&[0; 32], 3, &shown, &given));
		let mut altered = shown.clone();
		altered[1].1[5] ^= 0x10;
		assert!(!verify(&root, 3, &altered, &given));
		assert!(!verify(&root, 2, &shown, &given));
		assert!(!verify(&root, 4, &shown, &given));
		// No leaves; places that do not rise, or are twice, or that the
		// tree has not.
		assert!(!verify(&root, 3, &[], &[]));
		assert!(!verify(&root, 3, &[], &given));
		let turned = [shown[1], shown[0], shown[2]];
		assert!(!verify(&root, 3, &turned, &given));
		let twice = [shown[0], shown[0], shown[1], shown[2]];
		assert!(!verify(&root, 3, &twice, &given));
		let beyond = [shown[0], shown[1], (8, shown[2].1)];
		assert!(!verify(&root, 3, &beyond, &given));
		// And a height that no tree has.
		assert!(!verify(&root, 64, &shown, &given));
		assert!(!verify(&root, usize::MAX, &shown, &given));
	}

	#[test]
	fn merkle_entries() {
		// To change any entry of a word is to change its root, and what
		// showed its leaf shows it no more.
		let (word, tree, leaves) = tree_of(3, 4);
		for at in [0, 5, 17, 31] {
			let mut altered = word.clone();
			altered[at] += F::ONE;
			let other = Tree::new(&altered, 4);
			assert_ne!(other.root(), tree.root());
			let place = at / 4;
			let hash = leaf(&altered[4 * place..4 * place + 4]);
			assert_ne!(hash, leaves[place]);
			assert!(!verify(
				&tree.root(),
				3,
				&[(place, hash)],
				&tree.open(&[place])
			));
			assert!(verify(
				&other.root(),
				3,
				&[(place, hash)],
				&other.open(&[place])
			));
		}
		// And to cut it into other leaves is to make another tree.
		assert_ne!(Tree::new(&word, 2).root(), tree.root());
	}

	#[test]
	#[should_panic(expected = "no leaf of that length")]
	fn merkle_leaf_none() {
		Tree::new(&[F::ONE; 4], 0);
	}

	#[test]
	#[should_panic(expected = "no leaf of that length")]
	fn merkle_leaf_long() {
		Tree::new(&[F::ONE; 2 * (LEAF_MOST + 1)], LEAF_MOST + 1);
	}

	#[test]
	#[should_panic(expected = "a word that is not whole leaves")]
	fn merkle_not_whole() {
		Tree::new(&[F::ONE; 7], 2);
	}

	#[test]
	#[should_panic(expected = "leaves that make no tree")]
	fn merkle_no_tree() {
		Tree::new(&[F::ONE; 6], 2);
	}

	#[test]
	#[should_panic(expected = "leaves that make no tree")]
	fn merkle_no_word() {
		Tree::new(&[], 2);
	}

	#[test]
	#[should_panic(expected = "places that do not rise")]
	fn merkle_open_twice() {
		tree_of(2, 1).1.open(&[1, 1]);
	}

	#[test]
	#[should_panic(expected = "no leaf to show")]
	fn merkle_open_none() {
		tree_of(2, 1).1.open(&[]);
	}

	#[test]
	#[should_panic(expected = "a leaf that the tree has not")]
	fn merkle_open_beyond() {
		tree_of(2, 1).1.open(&[4]);
	}
}
