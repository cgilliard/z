//! Which units of a page file are in use: a bit for each.
//!
//! The map is kept in memory only. It is made again each time a file is
//! opened, by marking everything that the root record reaches, so it
//! cannot disagree with the file, and nothing of it need survive a crash.
//!
//! A page is put in the gap that fits it best: one of its own length if
//! there is one, else the shortest that is longer, whose rest stays a gap.
//! So the gaps that pages leave as they are freed are filled by pages of
//! their lengths, and what is left of the file between pages stays small,
//! however long the pages have come and gone. Only where no gap is long
//! enough does the file grow.
//!
//! To find them, the gaps up to [`RUNS`] units long are listed by length:
//! where each begins, a word each. A gap that is listed may since have
//! been taken, or become part of a longer one, and is looked at again in
//! the map before it is given out; the lists are made again from the map
//! once more of them is out of date than not. Longer gaps are looked for
//! in the map itself, after where the last was taken.

/// Gaps of up to so many units are listed by length: as long as the
/// longest page ([`crate::pagefile::MAX_UNITS`]).
const RUNS: usize = crate::pagefile::MAX_UNITS as usize;

/// A map of the units in use. The units from `end` on have never been
/// used, or are used no longer.
pub struct FreeMap {
	/// A bit for each unit, set for one in use.
	words: Vec<u64>,
	/// How many units at the start are never given out.
	reserved: u64,
	/// One past the last unit in use.
	end: u64,
	/// How many units are in use.
	used: u64,
	/// Where the last allocation ended.
	cursor: u64,
	/// The least length that a search of the whole map last failed to
	/// find, if nothing has been given back since: a search for as much
	/// or more would fail again, and is not made.
	no_run_of: u32,
	/// Where gaps begin, by their length less one: each gap that is no
	/// longer than [`RUNS`], and some that no longer are as listed. None
	/// until the map is first given out from.
	runs: Option<Vec<Vec<u64>>>,
	/// How many the lists hold in all.
	listed: usize,
}

impl FreeMap {
	/// A map with only its first `reserved` units in use.
	pub fn new(reserved: u64) -> Self {
		let mut map = Self {
			words: Vec::new(),
			reserved,
			end: reserved,
			used: 0,
			cursor: reserved,
			no_run_of: u32::MAX,
			runs: None,
			listed: 0,
		};
		map.set(0, reserved, true);
		map
	}

	/// How many units are in use, the reserved ones among them.
	pub fn used(&self) -> u64 {
		self.used
	}

	/// One past the last unit in use: the length, in units, that the
	/// file needs.
	pub fn end(&self) -> u64 {
		self.end
	}

	/// How many bytes the map itself holds, with its lists.
	pub fn memory(&self) -> usize {
		let lists = self.runs.iter().flatten().map(|list| list.capacity() * 8);
		self.words.capacity() * 8 + lists.sum::<usize>()
	}

	fn bit(&self, i: u64) -> bool {
		self.words
			.get((i / 64) as usize)
			.is_some_and(|w| w >> (i % 64) & 1 == 1)
	}

	/// Sets `start..start + n` in use or free, each of which must be the
	/// other way now.
	fn set(&mut self, start: u64, n: u64, used: bool) {
		let last = (start + n).div_ceil(64) as usize;
		if used && last > self.words.len() {
			self.words.resize(last, 0);
		}
		for i in start..start + n {
			let (w, b) = ((i / 64) as usize, i % 64);
			debug_assert_ne!(self.words[w] >> b & 1 == 1, used);
			self.words[w] ^= 1 << b;
		}
		if used {
			self.used += n;
			self.end = self.end.max(start + n);
		} else {
			self.used -= n;
		}
	}

	/// Whether every unit of `start..start + n` is in use.
	pub fn is_used(&self, start: u64, n: u64) -> bool {
		(start..start + n).all(|i| self.bit(i))
	}

	/// Whether no unit of `start..start + n` is in use.
	pub fn is_free(&self, start: u64, n: u64) -> bool {
		(start..start + n).all(|i| !self.bit(i))
	}

	/// Marks `start..start + n` in use, as the pages that a file's root
	/// reaches are when it is opened. If any of them is in use already,
	/// two things claim the same space: then nothing is marked, and the
	/// answer is `false`.
	pub fn mark(&mut self, start: u64, n: u64) -> bool {
		if n == 0 || !self.is_free(start, n) {
			return false;
		}
		self.set(start, n, true);
		true
	}

	/// Gives `start..start + n` back. They must all be in use, and none
	/// of them reserved: to give back what is not held is a fault in the
	/// program, and stops it.
	pub fn release(&mut self, start: u64, n: u64) {
		assert!(
			start >= self.reserved && self.is_used(start, n),
			"released units that were not in use"
		);
		self.set(start, n, false);
		self.no_run_of = u32::MAX;
		// The end falls back over a free tail, so that the file does not
		// go on growing past space that it has given up.
		if start + n == self.end {
			let mut end = start;
			while end > self.reserved && !self.bit(end - 1) {
				end -= 1;
			}
			self.end = end;
			self.cursor = self.cursor.min(end);
			return;
		}
		// The gap that it is now part of, listed.
		let (from, to) = (self.gap_from(start), self.gap_to(start + n));
		self.list(from, to - from);
	}

	/// Where the gap that ends at `at` begins: `at`, if the unit before it
	/// is in use. A word at a time, where a word is all free.
	fn gap_from(&self, mut at: u64) -> u64 {
		while at > self.reserved && !self.bit(at - 1) {
			let word = (at - 1) / 64;
			if at.is_multiple_of(64) && at - 64 >= self.reserved && self.words[word as usize] == 0 {
				at -= 64;
			} else {
				at -= 1;
			}
		}
		at
	}

	/// Where the gap that begins at `at` ends: `at`, if that unit is in
	/// use. A word at a time, where a word is all free.
	fn gap_to(&self, mut at: u64) -> u64 {
		while at < self.end && !self.bit(at) {
			let whole = at.is_multiple_of(64) && at + 64 <= self.end;
			match whole && self.words.get((at / 64) as usize).is_none_or(|w| *w == 0) {
				true => at += 64,
				false => at += 1,
			}
		}
		at
	}

	/// Lists the gap of `n` units from `start`, if it is short enough to
	/// be: and makes the lists again from the map, if too many of them are
	/// out of date.
	fn list(&mut self, start: u64, n: u64) {
		let Some(runs) = self.runs.as_mut() else {
			return;
		};
		if n as usize <= RUNS {
			runs[n as usize - 1].push(start);
			self.listed += 1;
		}
		// (There are never more gaps than free units, nor than half of
		// the units, and every gap is listed once at the most.)
		let free = self.end - self.used;
		if self.listed > 1024 + 2 * free.min(self.end / 2) as usize {
			self.relist();
		}
	}

	/// Makes the lists from the map: each gap up to [`RUNS`] long.
	fn relist(&mut self) {
		let mut runs = vec![Vec::new(); RUNS];
		let mut listed = 0;
		let mut i = self.reserved;
		while i < self.end {
			if self.bit(i) {
				i += 1;
				continue;
			}
			let from = i;
			i = self.gap_to(i);
			if (i - from) as usize <= RUNS {
				runs[(i - from) as usize - 1].push(from);
				listed += 1;
			}
		}
		// Taken from the back, the first in the file come first.
		runs.iter_mut().for_each(|list| list.reverse());
		(self.runs, self.listed) = (Some(runs), listed);
	}

	/// Whether the units `start..start + n` are a whole gap: free, with
	/// what is on each side in use, or the start of the file's units, or
	/// its end.
	fn is_gap(&self, start: u64, n: u64) -> bool {
		start >= self.reserved
			&& start + n <= self.end
			&& self.is_free(start, n)
			&& (start == self.reserved || self.bit(start - 1))
			&& (start + n == self.end || self.bit(start + n))
	}

	/// A listed gap that fits `n` units best: of that length, else the
	/// shortest that is longer. Where it begins, and how long it is.
	fn best(&mut self, n: u32) -> Option<(u64, u64)> {
		if self.runs.is_none() {
			self.relist();
		}
		for len in n as usize..=RUNS {
			loop {
				let runs = self.runs.as_mut().expect("lists made");
				let Some(start) = runs[len - 1].pop() else {
					break;
				};
				self.listed -= 1;
				if self.is_gap(start, len as u64) {
					return Some((start, len as u64));
				}
			}
		}
		None
	}

	/// Takes `n` units that lie together, and returns the first of them:
	/// from the listed gap that fits them best; else from a longer one,
	/// after the last taken or from the start; else past the end.
	pub fn alloc(&mut self, n: u32) -> u64 {
		assert!(n > 0);
		if n as usize <= RUNS
			&& let Some((start, len)) = self.best(n)
		{
			self.set(start, n as u64, true);
			if len > n as u64 {
				self.list(start + n as u64, len - n as u64);
			}
			return start;
		}
		let start = if n >= self.no_run_of {
			self.end
		} else if let Some(at) = self
			.find(self.cursor, self.end, n)
			.or_else(|| self.find(self.reserved, self.end, n))
		{
			at
		} else {
			self.no_run_of = n;
			self.end
		};
		self.set(start, n as u64, true);
		self.cursor = start + n as u64;
		// What is left of the gap on either side, listed.
		let (from, to) = (self.gap_from(start), self.gap_to(start + n as u64));
		if from < start {
			self.list(from, start - from);
		}
		if to > start + n as u64 {
			self.list(start + n as u64, to - start - n as u64);
		}
		start
	}

	/// The first run of `n` free units within `from..to`.
	fn find(&self, from: u64, to: u64, n: u32) -> Option<u64> {
		let n = n as u64;
		let (mut i, mut run) = (from, 0u64);
		while i < to {
			if i % 64 == 0 && i + 64 <= to {
				// A whole word at a step, where it is all one way.
				match self.words.get((i / 64) as usize).copied().unwrap_or(0) {
					u64::MAX => {
						run = 0;
						i += 64;
						continue;
					}
					0 => {
						if run + 64 >= n {
							return Some(i - run);
						}
						run += 64;
						i += 64;
						continue;
					}
					_ => {}
				}
			}
			if self.bit(i) {
				run = 0;
			} else {
				run += 1;
				if run == n {
					return Some(i + 1 - n);
				}
			}
			i += 1;
		}
		None
	}
}

#[cfg(test)]
mod test {
	use crate::freemap::FreeMap;
	use crate::pagetest::Rng;

	#[test]
	fn freemap_in_order_and_gaps_reused() {
		let mut m = FreeMap::new(16);
		assert_eq!((m.used(), m.end()), (16, 16));
		assert_eq!(m.alloc(2), 16);
		assert_eq!(m.alloc(8), 18);
		assert_eq!(m.alloc(1), 26);
		assert_eq!((m.used(), m.end()), (27, 27));
		// A gap of eight in the middle: too short for nine, right for
		// eight, and found again after the end is reached.
		m.release(18, 8);
		assert_eq!(m.alloc(9), 27);
		assert_eq!(m.alloc(3), 18);
		assert_eq!(m.alloc(5), 21);
		assert_eq!(m.alloc(1), 36);
		assert!(m.is_used(16, 21) && m.is_free(37, 100));
		// A free tail gives the end back.
		m.release(36, 1);
		m.release(27, 9);
		assert_eq!(m.end(), 27);
		assert_eq!(m.alloc(4), 27);
		assert!(m.memory() >= 8);
	}

	#[test]
	fn freemap_mark_refuses_what_is_claimed() {
		let mut m = FreeMap::new(16);
		assert!(m.mark(100, 8));
		assert!(m.mark(200, 2));
		assert!(!m.mark(107, 2), "overlaps the first by one");
		assert!(!m.mark(8, 2), "reserved");
		assert!(!m.mark(300, 0));
		assert!(m.is_free(108, 92) && m.is_used(100, 8));
		assert_eq!((m.used(), m.end()), (26, 202));
		// The space between is given out before the file grows.
		assert_eq!(m.alloc(84), 16);
		assert_eq!(m.alloc(92), 108);
		assert_eq!(m.alloc(1), 202);
	}

	#[test]
	#[should_panic(expected = "not in use")]
	fn freemap_release_of_free_space() {
		let mut m = FreeMap::new(16);
		let at = m.alloc(4);
		m.release(at, 5);
	}

	/// Against a list of flags, through many allocations and releases of
	/// every length: nothing is given out twice, the counts agree, and the
	/// file does not grow while a gap would have done.
	#[test]
	fn freemap_model() {
		// Fewer steps in a build for debugging, where they are slow.
		let steps = if cfg!(debug_assertions) { 2000 } else { 6000 };
		let mut rng = Rng::new(0xf7ee);
		for reserved in [0u64, 16, 64, 70] {
			let mut m = FreeMap::new(reserved);
			let mut model: Vec<bool> = vec![true; reserved as usize];
			let mut held: Vec<(u64, u32)> = Vec::new();
			for step in 0..steps {
				let grow = held.len() < 40 || (rng.next_u64() % 100 < 50 && held.len() < 400);
				if grow {
					let n = match rng.next_u64() % 10 {
						0 => 1 + (rng.next_u64() % 200) as u32,
						1..=3 => 8,
						_ => 1 + (rng.next_u64() % 4) as u32,
					};
					// Whether a gap of n was there before the end.
					let had_gap = model[reserved as usize..]
						.split(|u| *u)
						.any(|gap| gap.len() >= n as usize);
					let end_before = m.end();
					let at = m.alloc(n);
					assert!(at >= reserved);
					let after = (at + n as u64) as usize;
					if model.len() < after {
						model.resize(after, false);
					}
					for u in &mut model[at as usize..after] {
						assert!(!*u, "step {step}: a unit given out twice");
						*u = true;
					}
					if had_gap {
						assert!(
							after as u64 <= end_before,
							"step {step}: grew past a gap of {n}"
						);
					} else {
						assert_eq!(at, end_before, "step {step}");
					}
					held.push((at, n));
				} else {
					let (at, n) = held.swap_remove(rng.next_u64() as usize % held.len());
					m.release(at, n as u64);
					model[at as usize..(at + n as u64) as usize].fill(false);
					while model.len() > reserved as usize && !model[model.len() - 1] {
						model.pop();
					}
				}
				assert_eq!(m.used(), model.iter().filter(|u| **u).count() as u64);
				assert_eq!(m.end(), model.len() as u64, "step {step}");
			}
			for (i, u) in model.iter().enumerate() {
				assert_eq!(m.is_used(i as u64, 1), *u);
			}
		}
	}
}
