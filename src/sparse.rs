//! The hashes of a tree that is mostly empty ([`crate::tree`]), made
//! from those of its parts that are not.
//!
//! A part of such a tree with nothing in it has a hash that goes by its
//! height alone ([`Empty`]): so the hash of any part follows from the
//! parts under it, at some level below, that are not empty, however few
//! they are and however far apart. Here it is made from just those, a
//! level at a time; which is how the trie of the state
//! ([`crate::pagetrie`]) makes the hash of what a page holds, and the
//! hashes beside the way up from a key.
//!
//! The hashes are the tree's own, and nothing else: a node is
//! [`tree::node`] in the tree's domain, an empty leaf is
//! [`tree::EMPTY`], and the part at a level whose place is `i` is over
//! the leaves from `i` shifted up by the level. What is made here is
//! what [`tree::Tree`] makes of the same leaves.
//!
//! Nothing is allocated: the parts are combined in the caller's slice.

use crate::hash::{Digest, Domain};
use crate::tree::{self, EMPTY, HEIGHT_MOST};
use std::sync::OnceLock;

/// The hash of an empty part of each height, in one tree's domain.
pub struct Empty {
	domain: Domain,
	hashes: [Digest; HEIGHT_MOST + 1],
}

/// How many domains the hashes of empty parts may be kept for: more
/// than there are.
const DOMAINS: usize = 256;

/// The hashes of empty parts of each domain that has been asked for.
static EMPTIES: [OnceLock<Box<Empty>>; DOMAINS] = [const { OnceLock::new() }; DOMAINS];

impl Empty {
	/// The hashes of the empty parts of a tree whose domain is `domain`:
	/// an empty leaf, and above it the node over two of the height below.
	pub fn new(domain: Domain) -> Self {
		let mut hashes = [EMPTY; HEIGHT_MOST + 1];
		for level in 0..HEIGHT_MOST {
			hashes[level + 1] = tree::node(domain, &hashes[level], &hashes[level]);
		}
		Self { domain, hashes }
	}

	/// The same, made once for each domain and kept.
	pub fn of(domain: Domain) -> &'static Empty {
		let at = domain as usize;
		assert!(at < DOMAINS, "a domain past those kept");
		EMPTIES[at].get_or_init(|| Box::new(Self::new(domain)))
	}

	/// The domain that the tree's nodes are hashed in.
	pub fn domain(&self) -> Domain {
		self.domain
	}

	/// The hash of an empty part of `height` levels.
	pub fn at(&self, height: u32) -> &Digest {
		&self.hashes[height as usize]
	}

	/// The hash of the node over `left` and `right`.
	pub fn node(&self, left: &Digest, right: &Digest) -> Digest {
		tree::node(self.domain, left, right)
	}
}

/// `x` shifted down by `n` bits, which may be all of them.
fn shr(x: u128, n: u32) -> u128 {
	x.checked_shr(n).unwrap_or(0)
}

/// One level up: the parts at `level` that are not empty, ascending by
/// place, are put in the stead of their parents at the level above, in
/// place, a part with no sibling being paired with the hash of an empty
/// one. Returns how many parents there are.
pub fn level_up(empty: &Empty, level: u32, parts: &mut [(u128, Digest)]) -> usize {
	let n = parts.len();
	// The parts of this level are read from `r` and their parents written
	// from `w`, which is never ahead of what is still to be read: a parent
	// takes one part at the least.
	let (mut r, mut w) = (0, 0);
	while r < n {
		let (i, d) = parts[r];
		let (left, right) = if i & 1 == 1 {
			(*empty.at(level), d)
		} else if r + 1 < n && parts[r + 1].0 == i + 1 {
			r += 1;
			(d, parts[r].1)
		} else {
			(d, *empty.at(level))
		};
		r += 1;
		parts[w] = (i >> 1, empty.node(&left, &right));
		w += 1;
	}
	w
}

/// The hash of the part at the level `top`, from the parts under it at
/// `level` that are not empty: `parts`, each with its place at that
/// level, ascending and all under the one part. With none, it is the
/// hash of an empty part. The slice is used as scratch.
pub fn root(empty: &Empty, level: u32, top: u32, parts: &mut [(u128, Digest)]) -> Digest {
	root_with_path(empty, level, top, parts, None)
}

/// The same, or none if there are no parts: as the trie has a part with
/// nothing in it.
pub fn part(empty: &Empty, level: u32, top: u32, parts: &mut [(u128, Digest)]) -> Option<Digest> {
	(!parts.is_empty()).then(|| root(empty, level, top, parts))
}

/// As [`root`]; and also the hashes beside the way up from the part at
/// `level` whose place is `path.0`, which need not be one of `parts`:
/// from `level` up to `top`, the lowest first, written to `path.1`,
/// which has `top - level` of them.
pub fn root_with_path(
	empty: &Empty,
	level: u32,
	top: u32,
	parts: &mut [(u128, Digest)],
	mut path: Option<(u128, &mut [Digest])>,
) -> Digest {
	debug_assert!(level <= top && top as usize <= HEIGHT_MOST);
	debug_assert!(parts.windows(2).all(|w| w[0].0 < w[1].0), "parts ascend");
	debug_assert!(
		parts
			.iter()
			.all(|p| shr(p.0, top - level) == shr(parts[0].0, top - level)),
		"under one part"
	);
	if let Some((_, beside)) = &path {
		debug_assert_eq!(beside.len(), (top - level) as usize);
	}
	let mut n = parts.len();
	for l in level..top {
		if let Some((place, beside)) = &mut path {
			let other = *place ^ 1;
			beside[(l - level) as usize] = match parts[..n].binary_search_by_key(&other, |p| p.0) {
				Ok(i) => parts[i].1,
				Err(_) => *empty.at(l),
			};
			*place >>= 1;
		}
		n = level_up(empty, l, &mut parts[..n]);
	}
	if n == 0 { *empty.at(top) } else { parts[0].1 }
}

#[cfg(test)]
mod test {
	use crate::hash::{Digest, Domain};
	use crate::pagetest::Rng;
	use crate::sparse::{Empty, root, root_with_path, shr};
	use crate::tree::{EMPTY, Tree, climb, node};

	fn digest(rng: &mut Rng) -> Digest {
		let mut d = [0u8; 32];
		for eight in d.chunks_exact_mut(8) {
			eight.copy_from_slice(&rng.next_u64().to_le_bytes());
		}
		d
	}

	/// The definition, as it reads: a part is the node over its two
	/// halves, an empty leaf is nothing, and no table is used.
	fn naive(
		domain: Domain,
		level: u32,
		top: u32,
		place: u128,
		parts: &[(u128, Digest)],
	) -> Digest {
		let under: Vec<(u128, Digest)> = parts
			.iter()
			.copied()
			.filter(|p| shr(p.0, top - level) == place)
			.collect();
		let empty_of = |height: u32| (0..height).fold(EMPTY, |d, _| node(domain, &d, &d));
		if top == level {
			return under.first().map_or(empty_of(level), |p| p.1);
		}
		if under.is_empty() {
			return empty_of(top);
		}
		node(
			domain,
			&naive(domain, level, top - 1, 2 * place, &under),
			&naive(domain, level, top - 1, 2 * place + 1, &under),
		)
	}

	#[test]
	fn sparse_empty_parts() {
		for domain in [Domain::Outputs, Domain::Names] {
			let empty = Empty::of(domain);
			assert_eq!((*empty.at(0), empty.domain()), (EMPTY, domain));
			for height in [1u32, 5, 41, 128] {
				let tree = Tree::new(height as usize, domain);
				assert_eq!(*empty.at(height), tree.root(), "{height} levels");
				assert_eq!(root(empty, 0, height, &mut []), tree.root());
			}
			assert!(std::ptr::eq(empty, Empty::of(domain)), "made once");
		}
		assert_ne!(
			Empty::of(Domain::Outputs).at(3),
			Empty::of(Domain::Names).at(3)
		);
		// A lone part at its own level is the root.
		let d = [9u8; 32];
		assert_eq!(root(Empty::of(Domain::Names), 3, 3, &mut [(77, d)]), d);
	}

	/// Any parts, dense or sparse, at any level, under any part: the hash
	/// is the definition's, and every way up leads to it.
	#[test]
	fn sparse_roots_are_the_definitions() {
		let mut rng = Rng::new(0x5a45);
		let domain = Domain::Outputs;
		let empty = Empty::of(domain);
		for round in 0..60 {
			let height = 1 + rng.next_u64() as u32 % 7;
			let level = rng.next_u64() as u32 % 100;
			let top = level + height;
			let parent = u128::from(rng.next_u64() % (1 << 20));
			let slots = 1u64 << height;
			let fill = match round % 6 {
				0 => 0,
				1 => 1,
				2 => slots,
				3 => slots.min(3),
				_ => 1 + rng.next_u64() % slots,
			};
			let mut picked: Vec<u64> = (0..slots).collect();
			for i in 0..fill as usize {
				let j = i + rng.next_u64() as usize % (slots as usize - i);
				picked.swap(i, j);
			}
			picked.truncate(fill as usize);
			picked.sort_unstable();
			let parts: Vec<(u128, Digest)> = picked
				.iter()
				.map(|s| (parent << height | u128::from(*s), digest(&mut rng)))
				.collect();
			let want = naive(domain, level, top, parent, &parts);
			assert_eq!(
				root(empty, level, top, &mut parts.clone()),
				want,
				"round {round}"
			);
			let somewhere = parent << height | u128::from(rng.next_u64() % slots);
			for target in [parts.first().map(|p| p.0), Some(somewhere)]
				.into_iter()
				.flatten()
			{
				let mut beside = vec![EMPTY; height as usize];
				let got = root_with_path(
					empty,
					level,
					top,
					&mut parts.clone(),
					Some((target, &mut beside)),
				);
				assert_eq!(got, want);
				let at = parts
					.iter()
					.find(|p| p.0 == target)
					.map_or(*empty.at(level), |p| p.1);
				assert_eq!(climb(domain, &at, target, &beside), want, "round {round}");
				assert_ne!(climb(domain, &digest(&mut rng), target, &beside), want);
			}
		}
	}

	/// A few leaves under the whole of a tall tree: as [`Tree`] has it,
	/// at every level, and by every way up.
	#[test]
	fn sparse_tall_trees_are_the_trees() {
		let mut rng = Rng::new(0x7a11);
		for (height, domain, places) in [
			(
				41u32,
				Domain::Outputs,
				vec![
					0u128,
					1,
					2,
					77,
					1 << 20,
					(1 << 20) + 1,
					(1 << 40) - 1,
					1 << 40,
					(1 << 41) - 1,
				],
			),
			(
				128,
				Domain::Names,
				vec![
					0,
					3,
					1 << 64,
					(1 << 127) - 1,
					1 << 127,
					u128::MAX - 1,
					u128::MAX,
				],
			),
		] {
			let empty = Empty::of(domain);
			let leaves: Vec<(u128, Digest)> =
				places.iter().map(|p| (*p, digest(&mut rng))).collect();
			let mut tree = Tree::new(height as usize, domain);
			for (place, leaf) in &leaves {
				tree.put(*place, *leaf);
			}
			assert_eq!(root(empty, 0, height, &mut leaves.clone()), tree.root());
			// In two steps, through the parts at a level between.
			for between in [1u32, 17, height - 1] {
				let mut parts: Vec<(u128, Digest)> = Vec::new();
				for group in leaves.chunk_by(|a, b| shr(a.0, between) == shr(b.0, between)) {
					let part = root(empty, 0, between, &mut group.to_vec());
					let place = shr(group[0].0, between);
					assert_eq!(tree.kept_at(between as usize, place), Some(part));
					parts.push((place, part));
				}
				assert_eq!(root(empty, between, height, &mut parts), tree.root());
			}
			for place in places.iter().chain(&[5, 1 << 39]) {
				let mut beside = vec![EMPTY; height as usize];
				root_with_path(
					empty,
					0,
					height,
					&mut leaves.clone(),
					Some((*place, &mut beside)),
				);
				assert_eq!(beside, tree.beside(*place));
			}
		}
	}
}
