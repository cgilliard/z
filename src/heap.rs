//! How much memory the node has from the heap: the allocator of the
//! system, with a count kept of what is taken from it and given back.
//!
//! The count is of the bytes asked for, which is a little under what the
//! system sets aside for them, and is not of the stacks of the threads.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The bytes that are allocated now.
static CURRENT: AtomicUsize = AtomicUsize::new(0);
/// The most that have been allocated at once.
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// The allocator of the system, counting.
pub struct Counting;

fn took(bytes: usize) {
	let current = CURRENT.fetch_add(bytes, Ordering::Relaxed) + bytes;
	PEAK.fetch_max(current, Ordering::Relaxed);
}

fn gave(bytes: usize) {
	CURRENT.fetch_sub(bytes, Ordering::Relaxed);
}

// Each of these does what the allocator of the system does, to which the
// caller's promises are passed on as they are, and counts.
unsafe impl GlobalAlloc for Counting {
	unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
		let ptr = unsafe { System.alloc(layout) };
		if !ptr.is_null() {
			took(layout.size());
		}
		ptr
	}

	unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
		let ptr = unsafe { System.alloc_zeroed(layout) };
		if !ptr.is_null() {
			took(layout.size());
		}
		ptr
	}

	unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
		unsafe { System.dealloc(ptr, layout) };
		gave(layout.size());
	}

	unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
		let new = unsafe { System.realloc(ptr, layout, new_size) };
		// What could not be made larger or smaller is as it was.
		if !new.is_null() {
			if new_size >= layout.size() {
				took(new_size - layout.size());
			} else {
				gave(layout.size() - new_size);
			}
		}
		new
	}
}

/// How many bytes are allocated now.
pub fn current() -> usize {
	CURRENT.load(Ordering::Relaxed)
}

/// The most bytes that have been allocated at once since the node began.
pub fn peak() -> usize {
	PEAK.load(Ordering::Relaxed)
}

#[cfg(test)]
mod test {
	use crate::heap;

	#[test]
	fn heap_counts() {
		// Other tests allocate while this one runs, so the counts are
		// held against a size that none of them comes near.
		const LARGE: usize = 256 * 1024 * 1024;
		let before = heap::current();
		assert!(before > 0);
		assert!(heap::peak() >= before);

		let mut large: Vec<u8> = Vec::with_capacity(LARGE);
		assert!(heap::current() >= LARGE);
		assert!(heap::peak() >= LARGE);

		// Made larger, and smaller.
		large.reserve_exact(2 * LARGE);
		assert!(heap::current() >= 2 * LARGE);
		large.shrink_to(LARGE);
		assert!(heap::current() >= LARGE);
		assert!(heap::current() < 2 * LARGE);

		drop(large);
		assert!(heap::current() < LARGE);
		// The most there was is remembered.
		assert!(heap::peak() >= 2 * LARGE);
	}
}
