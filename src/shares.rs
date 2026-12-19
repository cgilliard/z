//! A table that is shared among holders, and keeps no place for whoever
//! came first.
//!
//! Each entry is of a holder, with a rank: the lower goes first. The
//! entries of each holder are kept in the order of their ranks, and the
//! holders in the order of what each weighs (how many it has, unless it is
//! told otherwise), with what each would let go first. Both are kept as
//! entries are put in and taken out, and nothing is gone through to answer
//! what is asked of them: how much a holder has, which holder has the
//! most, and what it lets go first. So whatever a table holds, what is done
//! for one more costs the same.
//!
//! What a full table does is its owner's to say. The rule that every table
//! of the node follows is [`Shares::room`]: one more of a holder is had, in
//! the place of what the holder that has the most lets go first, unless
//! that holder would then have more than any other has. None keeps its
//! place by coming first, and those that are as many as there is room for
//! take turns.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;

/// What a holder's entries weigh, of their ranks and ids, the first to
/// go first: and which of them it would let go first, if any.
pub type Weigh<I, R> = fn(&BTreeSet<(R, I)>) -> (usize, Option<(R, I)>);

/// A holder as the holders are ordered: what it weighs, its first, and
/// it ([`Shares::heaviest`]).
type Placed<H, I, R> = (usize, Reverse<(R, I)>, H);

/// The entries of the ids `I`, each of a holder `H` and of a rank `R`.
#[derive(Debug)]
pub struct Shares<H, I, R> {
	items: HashMap<I, (H, R)>,
	of: HashMap<H, BTreeSet<(R, I)>>,
	/// Of each holder that has anything to let go: what it weighs, and its
	/// first; and so the holders, the one that weighs most last, and of
	/// those that weigh as much, the one whose first goes first.
	placed: HashMap<H, (usize, (R, I))>,
	order: BTreeSet<Placed<H, I, R>>,
	weigh: Weigh<I, R>,
}

/// What a holder weighs, of its entries: how many there are; and its first.
fn counted<I: Copy + Ord, R: Copy + Ord>(entries: &BTreeSet<(R, I)>) -> (usize, Option<(R, I)>) {
	(entries.len(), entries.first().copied())
}

impl<H, I, R> Default for Shares<H, I, R>
where
	H: Copy + Eq + Hash + Ord,
	I: Copy + Eq + Hash + Ord,
	R: Copy + Ord,
{
	fn default() -> Self {
		Self::new()
	}
}

impl<H, I, R> Shares<H, I, R>
where
	H: Copy + Eq + Hash + Ord,
	I: Copy + Eq + Hash + Ord,
	R: Copy + Ord,
{
	/// A table whose holders weigh as many as they have.
	pub fn new() -> Self {
		Self::weighed(counted)
	}

	/// A table whose holders weigh as `weigh` says, of their entries. (It
	/// goes through a holder's entries: so it is for tables of which a
	/// holder has but a few.)
	pub fn weighed(weigh: Weigh<I, R>) -> Self {
		Self {
			items: HashMap::new(),
			of: HashMap::new(),
			placed: HashMap::new(),
			order: BTreeSet::new(),
			weigh,
		}
	}

	pub fn len(&self) -> usize {
		self.items.len()
	}

	pub fn is_empty(&self) -> bool {
		self.items.is_empty()
	}

	/// The holder and the rank of `id`, if it is held.
	pub fn get(&self, id: &I) -> Option<&(H, R)> {
		self.items.get(id)
	}

	/// How many entries `holder` has.
	pub fn count(&self, holder: &H) -> usize {
		self.of.get(holder).map_or(0, BTreeSet::len)
	}

	/// The entries of `holder`, the first to go first.
	pub fn of(&self, holder: &H) -> impl DoubleEndedIterator<Item = &(R, I)> {
		self.of.get(holder).into_iter().flatten()
	}

	/// The ids that are held.
	pub fn ids(&self) -> impl Iterator<Item = &I> {
		self.items.keys()
	}

	/// Has `id` be of `holder`, of the rank `rank`: in the place of what
	/// it was, if it was held.
	pub fn insert(&mut self, holder: H, id: I, rank: R) {
		self.remove(&id);
		self.items.insert(id, (holder, rank));
		self.of.entry(holder).or_default().insert((rank, id));
		self.reorder(holder);
	}

	/// Holds `id` no more: of which holder it was, and of what rank.
	pub fn remove(&mut self, id: &I) -> Option<(H, R)> {
		let (holder, rank) = self.items.remove(id)?;
		if let Some(entries) = self.of.get_mut(&holder) {
			entries.remove(&(rank, *id));
			if entries.is_empty() {
				self.of.remove(&holder);
			}
		}
		self.reorder(holder);
		Some((holder, rank))
	}

	/// Holds nothing.
	pub fn clear(&mut self) {
		self.items.clear();
		self.of.clear();
		self.placed.clear();
		self.order.clear();
	}

	/// What `holder` weighs, and its first ([`Weigh`]).
	pub fn weight(&self, holder: &H) -> (usize, Option<(R, I)>) {
		match self.of.get(holder) {
			Some(entries) => (self.weigh)(entries),
			None => (0, None),
		}
	}

	/// The holder that weighs most, with what it weighs and its first: of
	/// those that weigh as much, the one whose first goes first.
	pub fn heaviest(&self) -> Option<(H, usize, I)> {
		let (weight, Reverse((_, id)), holder) = self.order.last()?;
		Some((*holder, *weight, *id))
	}

	/// What is to be let go for one more of a holder that would then weigh
	/// `would`: the first of the holder that weighs most, if that weighs no
	/// less. None, where the one that would weigh most is the holder that
	/// has one more: or where nothing is held.
	pub fn room(&self, would: usize) -> Option<I> {
		let (_, weight, first) = self.heaviest()?;
		(would <= weight).then_some(first)
	}

	/// `holder` is placed again among the holders, as it is now.
	fn reorder(&mut self, holder: H) {
		if let Some((weight, first)) = self.placed.remove(&holder) {
			self.order.remove(&(weight, Reverse(first), holder));
		}
		let (weight, first) = self.weight(&holder);
		if let Some(first) = first {
			self.placed.insert(holder, (weight, first));
			self.order.insert((weight, Reverse(first), holder));
		}
	}
}

#[cfg(test)]
mod test {
	use crate::shares::Shares;

	#[test]
	fn shares_room() {
		// Three holders: one of three entries, one of two, one of one.
		let mut shares: Shares<u8, u32, u64> = Shares::new();
		for (holder, id, rank) in [
			(1, 10, 5),
			(1, 11, 3),
			(1, 12, 9),
			(2, 20, 1),
			(2, 21, 2),
			(3, 30, 0),
		] {
			shares.insert(holder, id, rank);
		}
		assert_eq!(shares.len(), 6);
		assert_eq!(
			(shares.count(&1), shares.count(&2), shares.count(&4)),
			(3, 2, 0)
		);
		// The heaviest is the first, and its first goes first.
		assert_eq!(shares.heaviest(), Some((1, 3, 11)));
		// One more of a holder that would then have no more than it: had,
		// for that one. Of the holder that has the most: not.
		assert_eq!(shares.room(1), Some(11));
		assert_eq!(shares.room(3), Some(11));
		assert_eq!(shares.room(4), None);
		// Of two that weigh as much, the one whose first goes first.
		shares.insert(2, 22, 7);
		assert_eq!(shares.heaviest(), Some((2, 3, 20)));
		// Taken out, and put in again of another rank.
		assert_eq!(shares.remove(&20), Some((2, 1)));
		assert_eq!(shares.heaviest(), Some((1, 3, 11)));
		shares.insert(1, 11, 8);
		assert_eq!(
			shares.of(&1).map(|(_, id)| *id).collect::<Vec<_>>(),
			[10, 11, 12]
		);
		assert_eq!(shares.heaviest(), Some((1, 3, 10)));
		for id in [10, 11, 12, 21, 22, 30] {
			assert!(shares.remove(&id).is_some());
		}
		assert!(shares.is_empty() && shares.heaviest().is_none());
		assert_eq!(shares.remove(&10), None);
	}

	#[test]
	fn shares_weighed() {
		// A holder weighs its odd ids only, and lets go of them only.
		let mut shares: Shares<u8, u32, u64> = Shares::weighed(|entries| {
			let odd = entries.iter().filter(|(_, id)| id % 2 == 1);
			(odd.clone().count(), odd.copied().next())
		});
		shares.insert(1, 2, 0);
		shares.insert(1, 4, 1);
		assert_eq!(shares.heaviest(), None);
		shares.insert(1, 5, 9);
		shares.insert(2, 7, 3);
		shares.insert(2, 9, 4);
		assert_eq!(shares.heaviest(), Some((2, 2, 7)));
		assert_eq!(shares.weight(&1), (1, Some((9, 5))));
	}
}
