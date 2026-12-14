//! Work divided among threads: for the prover, whose long loops are
//! each over many things that do not wait on one another.
//!
//! The threads are scoped: they are begun for a piece of work and are
//! done when it is, so they borrow what they work on as any code does,
//! and nothing here is unsafe. A piece of work that is small is done
//! where it is called from, with no thread begun.
//!
//! What is made does not go by how the work is divided. Each part
//! makes what it would have made alone, and where the parts' results
//! are added it is in the field, where adding is the same in any order.

use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// How few products, or things that cost about as much, a thread is
/// begun for: fewer are done where they are.
pub const LEAST: usize = 1 << 13;

/// How many threads work is divided among, when it is set: nothing
/// when it is not, and the processor's own number is used.
static THREADS: AtomicUsize = AtomicUsize::new(0);

/// How many threads work is divided among.
///
/// But one, when it is not set, in a build that counts what the tests
/// run (`cfg(coverage)`, as `cargo llvm-cov` sets it): the threads would
/// each count every product in the same few places in memory, and wait
/// on each other for them, and a proof would be many times as long made
/// by all of them as by one.
pub fn threads() -> usize {
	match THREADS.load(Ordering::Relaxed) {
		0 if cfg!(coverage) => 1,
		0 => thread::available_parallelism().map_or(1, |count| count.get()),
		set => set,
	}
}

/// Has work be divided among `count` threads from now on: or among as
/// many as the processor has, if `count` is nothing. It is for a node
/// that proves beside other work, and leaves that some of the
/// processor.
pub fn set_threads(count: usize) {
	THREADS.store(count, Ordering::Relaxed);
}

/// The parts that `len` things are divided into, for threads: no part
/// of fewer than `least` things, unless there are fewer in all; and
/// each but the last of a whole number of `grain`s. They are in order,
/// and together are all the things.
fn parts(len: usize, grain: usize, least: usize) -> Vec<Range<usize>> {
	let grain = grain.max(1);
	let most = (len / least.max(grain)).clamp(1, threads());
	// As even as whole grains let them be.
	let grains = len.div_ceil(grain);
	let each = grains.div_ceil(most) * grain;
	let starts = (0..len).step_by(each.max(1));
	starts.map(|from| from..(from + each).min(len)).collect()
}

/// Does `work` on each part of `0..len`, the parts on threads of their
/// own: what each makes, in the order of the parts. A part is of
/// `least` things or more, so that few things are one part, done here.
pub fn ranges<R: Send>(
	len: usize,
	least: usize,
	work: impl Fn(Range<usize>) -> R + Sync,
) -> Vec<R> {
	let mut parts = parts(len, 1, least).into_iter();
	let Some(first) = parts.next() else {
		return Vec::new();
	};
	let work = &work;
	thread::scope(|scope| {
		// The other parts are begun, and the first is done here.
		let begun: Vec<_> = parts.map(|part| scope.spawn(move || work(part))).collect();
		let mut made = vec![work(first)];
		made.extend(
			begun
				.into_iter()
				.map(|part| part.join().expect("a part of the work failed")),
		);
		made
	})
}

/// Does `work` on each part of `items`, the parts on threads of their
/// own: `work` is given where its part begins, and the part. A part is
/// of whole `grain`s, and of `least` items or more.
pub fn chunks<T: Send>(
	items: &mut [T],
	grain: usize,
	least: usize,
	work: impl Fn(usize, &mut [T]) + Sync,
) {
	let parts = parts(items.len(), grain, least);
	let work = &work;
	thread::scope(|scope| {
		let mut left = items;
		let mut first = None;
		for part in parts {
			let (own, rest) = left.split_at_mut(part.len());
			left = rest;
			match first {
				None => first = Some((part.start, own)),
				Some(_) => {
					scope.spawn(move || work(part.start, own));
				}
			}
		}
		if let Some((from, own)) = first {
			work(from, own);
		}
	});
}

/// Does `work` on each part of `first` with the same part of `second`,
/// which is as long: as [`chunks`] does, for two that go together.
pub fn pairs<T: Send, U: Send>(
	first: &mut [T],
	second: &mut [U],
	least: usize,
	work: impl Fn(usize, &mut [T], &mut [U]) + Sync,
) {
	assert!(first.len() == second.len(), "two of unlike lengths");
	let parts = parts(first.len(), 1, least);
	let work = &work;
	thread::scope(|scope| {
		let (mut left, mut right) = (first, second);
		let mut here = None;
		for part in parts {
			let (own, rest) = left.split_at_mut(part.len());
			let (with, others) = right.split_at_mut(part.len());
			(left, right) = (rest, others);
			match here {
				None => here = Some((part.start, own, with)),
				Some(_) => {
					scope.spawn(move || work(part.start, own, with));
				}
			}
		}
		if let Some((from, own, with)) = here {
			work(from, own, with);
		}
	});
}

/// Does `work` on each part of several `lanes` together, which are all
/// as long: every lane is divided at the same places, and `work` is
/// given where a part begins and that part of each lane.
pub fn lanes<T: Send>(
	lanes: Vec<&mut [T]>,
	least: usize,
	work: impl Fn(usize, Vec<&mut [T]>) + Sync,
) {
	let len = lanes.first().map_or(0, |lane| lane.len());
	assert!(
		lanes.iter().all(|lane| lane.len() == len),
		"lanes of unlike lengths"
	);
	let parts = parts(len, 1, least);
	let work = &work;
	thread::scope(|scope| {
		let mut left = lanes;
		let mut here = None;
		for part in parts {
			let mut own = Vec::with_capacity(left.len());
			let mut rest = Vec::with_capacity(left.len());
			for lane in left {
				let (first, after) = lane.split_at_mut(part.len());
				own.push(first);
				rest.push(after);
			}
			left = rest;
			match here {
				None => here = Some((part.start, own)),
				Some(_) => {
					scope.spawn(move || work(part.start, own));
				}
			}
		}
		if let Some((from, own)) = here {
			work(from, own);
		}
	});
}

/// Makes `len` things, the thing at each place by `make`, on threads:
/// in the order of the places. A thread makes `least` or more. The
/// things are first all as a thing is by default, which for a number
/// costs nothing, and each thread then puts its own where they go.
pub fn made<T: Clone + Default + Send>(
	len: usize,
	least: usize,
	make: impl Fn(usize) -> T + Sync,
) -> Vec<T> {
	let mut all = vec![T::default(); len];
	chunks(&mut all, 1, least, |from, part| {
		for (at, thing) in part.iter_mut().enumerate() {
			*thing = make(from + at);
		}
	});
	all
}

#[cfg(test)]
pub(crate) mod test {
	use crate::par::{chunks, lanes, made, pairs, parts, ranges, set_threads, threads};
	use std::sync::{Mutex, MutexGuard};

	/// The tests that set the number of threads, one at a time: it is
	/// one number for the whole program.
	static SET: Mutex<()> = Mutex::new(());

	/// Held by a test while it sets the number of threads: the number
	/// is unset again when it is let go, however the test ends.
	pub(crate) struct Alone<'a>(#[allow(dead_code)] MutexGuard<'a, ()>);

	impl Drop for Alone<'_> {
		fn drop(&mut self) {
			set_threads(0);
		}
	}

	pub(crate) fn alone() -> Alone<'static> {
		Alone(SET.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
	}

	#[test]
	fn par_threads() {
		let _one = alone();
		assert!(threads() >= 1);
		set_threads(3);
		assert_eq!(threads(), 3);
		// Things enough for three parts: and too few for more than
		// one.
		assert_eq!(parts(30, 1, 10), [0..10, 10..20, 20..30]);
		assert_eq!(parts(30, 1, 16), vec![(0..30)]);
		assert_eq!(parts(5, 1, 10), vec![(0..5)]);
		assert_eq!(parts(0, 1, 10), []);
		// Whole grains, but for the last: and no more parts than
		// threads.
		assert_eq!(parts(100, 8, 1), [0..40, 40..80, 80..100]);
		assert_eq!(parts(100, 64, 1), vec![(0..100)]);
		assert_eq!(parts(200, 64, 1), [0..128, 128..200]);
		assert_eq!(parts(7, 0, 0), [0..3, 3..6, 6..7]);
		set_threads(1);
		assert_eq!(parts(100, 8, 1), vec![(0..100)]);
		set_threads(0);
		assert!(threads() >= 1);
	}

	#[test]
	fn par_ranges() {
		let _one = alone();
		for count in [1, 2, 5] {
			set_threads(count);
			// Each part makes its own, and they come back in order.
			let sums = ranges(1000, 10, |part| part.sum::<usize>());
			assert_eq!(sums.len(), count);
			assert_eq!(sums.iter().sum::<usize>(), 499_500);
			let firsts = ranges(1000, 10, |part| part.start);
			assert!(firsts.windows(2).all(|two| two[0] < two[1]));
			assert!(ranges(0, 10, |part| part.len()).is_empty());
		}
		set_threads(0);
	}

	#[test]
	fn par_chunks() {
		let _one = alone();
		for count in [1, 3, 8] {
			set_threads(count);
			let mut items = vec![0usize; 103];
			chunks(&mut items, 4, 1, |from, part| {
				// A part begins at a whole grain.
				assert!(from.is_multiple_of(4));
				for (at, item) in part.iter_mut().enumerate() {
					*item = from + at;
				}
			});
			assert!(items.iter().enumerate().all(|(at, item)| at == *item));
			chunks(&mut [0u8; 0], 4, 1, |_, _| panic!("nothing to do"));
		}
		set_threads(0);
	}

	#[test]
	fn par_pairs() {
		let _one = alone();
		for count in [1, 3] {
			set_threads(count);
			let mut first: Vec<usize> = (0..100).collect();
			let mut second = vec![0usize; 100];
			pairs(&mut first, &mut second, 10, |from, own, with| {
				for (at, (a, b)) in own.iter_mut().zip(with).enumerate() {
					*b = *a + 1;
					*a = from + at;
				}
			});
			assert!(first.iter().enumerate().all(|(at, a)| at == *a));
			assert!(second.iter().enumerate().all(|(at, b)| at + 1 == *b));
		}
	}

	#[test]
	fn par_lanes() {
		let _one = alone();
		for count in [1, 3] {
			set_threads(count);
			let mut all = vec![0usize; 300];
			lanes(all.chunks_exact_mut(100).collect(), 10, |from, mut own| {
				assert_eq!(own.len(), 3);
				for (lane, part) in own.iter_mut().enumerate() {
					for (at, item) in part.iter_mut().enumerate() {
						*item = 1000 * lane + from + at;
					}
				}
			});
			assert!(
				all.iter()
					.enumerate()
					.all(|(at, item)| 1000 * (at / 100) + at % 100 == *item)
			);
			lanes(Vec::<&mut [u8]>::new(), 10, |_, _| panic!("nothing to do"));
		}
	}

	#[test]
	#[should_panic(expected = "lanes of unlike lengths")]
	fn par_lanes_unlike() {
		let (mut first, mut second) = ([0u8; 2], [0u8; 3]);
		lanes(vec![&mut first[..], &mut second[..]], 1, |_, _| {});
	}

	#[test]
	#[should_panic(expected = "two of unlike lengths")]
	fn par_pairs_unlike() {
		pairs(&mut [0u8; 2], &mut [0u8; 3], 1, |_, _, _| {});
	}

	#[test]
	fn par_made() {
		let _one = alone();
		for count in [1, 4] {
			set_threads(count);
			let squares = made(500, 10, |at| at * at);
			assert!(
				squares
					.iter()
					.enumerate()
					.all(|(at, square)| at * at == *square)
			);
			assert!(made(0, 10, |at| at).is_empty());
		}
		set_threads(0);
	}

	#[test]
	#[should_panic(expected = "a part of the work failed")]
	fn par_fails() {
		// The parts are of ten or more, so with fewer than twenty
		// things there is one part, done here: with more, another
		// thread has the rest, and its failing is this one's.
		let _one = alone();
		set_threads(2);
		ranges(40, 10, |part| assert!(part.start == 0, "the second part"));
	}
}
