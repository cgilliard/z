//! What the tests of every part of the node share.

use crate::field::F;
use crate::random::Rng;
use std::path::PathBuf;
use std::sync::Once;
use std::time::{Duration, SystemTime};

/// What the name of every directory of a test begins with.
const PREFIX: &str = "tabnode-test-";

/// How old a directory of a test is when it is taken to be left over:
/// no test goes on for as long.
const LEFT_OVER: Duration = Duration::from_secs(3600);

/// Where the test called `test` keeps its files: a directory of its own
/// in the directory that the system has for what is not to be kept. The
/// name has the number of this process in it, so that tests that are
/// run twice at the same time, on one machine, do not have each other's
/// files. It is for the test to make the directory, and to take it away
/// when it is done.
///
/// A test that fails does not take its directory away, and its name is
/// not used again by a later run, which is another process. So what
/// tests left behind long ago is taken away here, the first time that a
/// test asks for a directory.
pub(crate) fn scratch(test: &str) -> PathBuf {
	static SWEPT: Once = Once::new();
	SWEPT.call_once(sweep);
	let name = format!("{}{}-{}", PREFIX, std::process::id(), test);
	std::env::temp_dir().join(name)
}

/// `count` elements of the field of no pattern: the same ones each time
/// for a `seed`, and others for another.
pub(crate) fn elements(seed: u8, count: usize) -> Vec<F> {
	let mut rng = Rng::from_seed(&[seed; 32]);
	let element = |_| F(u128::from_le_bytes(rng.bytes()));
	(0..count).map(element).collect()
}

/// Takes away the directories of tests that are old enough to be left
/// over. What cannot be looked at or taken away is left.
fn sweep() {
	let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
		return;
	};
	for entry in entries.flatten() {
		let ours = entry.file_name().to_string_lossy().starts_with(PREFIX);
		let modified = entry.metadata().and_then(|meta| meta.modified());
		let age = modified
			.ok()
			.and_then(|at| SystemTime::now().duration_since(at).ok());
		if ours && age.is_some_and(|age| age > LEFT_OVER) {
			let _ = std::fs::remove_dir_all(entry.path());
		}
	}
}

/// Takes the directory away when it is dropped: for a test that is to
/// stop at a fault, and so cannot take it away at its end.
pub(crate) struct Removed(pub PathBuf);

impl Drop for Removed {
	fn drop(&mut self) {
		let _ = std::fs::remove_dir_all(&self.0);
	}
}

/// Numbers of no pattern, for a test that tries a great many things:
/// the same ones each time for a seed, quick to make, and random in no
/// sense that anything else here needs.
pub(crate) struct Tries(pub u64);

impl Tries {
	/// The next number.
	pub(crate) fn next(&mut self) -> u64 {
		self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
		let mut z = self.0;
		z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
		z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
		z ^ (z >> 31)
	}

	/// One that is less than `under`, which is taken to be one if it
	/// is nothing.
	pub(crate) fn under(&mut self, under: usize) -> usize {
		(self.next() % under.max(1) as u64) as usize
	}
}

/// How many times a test that tries a great many things is to try, and
/// from what seed: `tries` and `seed`, unless the environment says
/// otherwise.
///
/// - `TABMINER_FUZZ_SCALE`: so many times `tries`. The tests are quick
///   as they are run with every change, and are run for far longer
///   each night (`fuzz.yml`), which sets this.
/// - `TABMINER_FUZZ_ITERS`: so many, whatever `tries` is.
/// - `TABMINER_FUZZ_SEED`: that seed, and not `seed`: each night another,
///   so that what is tried is not the same things night after night.
///
/// What it comes to is written, so that a run that fails can be run
/// again as it was.
pub(crate) fn fuzz_params(tries: u64, seed: u64) -> (u64, u64) {
	let var = |name: &str| {
		std::env::var(name)
			.ok()
			.and_then(|value| value.parse().ok())
	};
	let scaled = tries.saturating_mul(var("TABMINER_FUZZ_SCALE").unwrap_or(1));
	let tries = var("TABMINER_FUZZ_ITERS").unwrap_or(scaled);
	let seed = var("TABMINER_FUZZ_SEED").unwrap_or(seed);
	eprintln!(
		"fuzz: {} tries, seed {} (TABMINER_FUZZ_SEED={} to run it again)",
		tries, seed, seed
	);
	(tries, seed)
}

thread_local! {
	static QUIET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While it is kept, what this thread comes to a stop at is not told
/// of: for a test that has what it tries come to a stop, and counts
/// that. It is of this thread alone. What tells of a stop is the
/// process's, and the tests run side by side: were it taken away, what
/// another test failed with would not be told of either.
pub(crate) struct Quiet(bool);

impl Quiet {
	pub(crate) fn new() -> Self {
		static HOOKED: Once = Once::new();
		HOOKED.call_once(|| {
			let tell = std::panic::take_hook();
			std::panic::set_hook(Box::new(move |info| {
				if !QUIET.with(|quiet| quiet.get()) {
					tell(info)
				}
			}));
		});
		Self(QUIET.with(|quiet| quiet.replace(true)))
	}
}

impl Drop for Quiet {
	fn drop(&mut self) {
		QUIET.with(|quiet| quiet.set(self.0));
	}
}

/// Tries what reads bytes that anyone may send, `decode`, on a great
/// many things that are nearly what it is to read: each of `samples`,
/// which it is to read, with a bit turned, a byte or a run of them made
/// another, cut short, made longer, a run of it said twice, or the end
/// of another sample put after its beginning; and bytes of no pattern.
///
/// `decode` gives nothing where it does not take the bytes; and where
/// it does, the bytes that what it read is written as, or nothing if
/// there is no writing it. It is never to come to a stop: and what it
/// reads is to be written as the very bytes that it was read from, so
/// that no two runs of bytes are one thing.
///
/// How many of what was tried was read is given. It fails with all that
/// went wrong, and the seed, with which it is run again as it was
/// ([`fuzz_params`]). `tries` is how many are tried as the tests are
/// run with every change.
pub(crate) fn fuzz_decoder(
	name: &str,
	samples: &[Vec<u8>],
	tries: u64,
	decode: impl Fn(&[u8]) -> Option<Option<Vec<u8>>>,
) -> usize {
	let (tries, seed) = fuzz_params(tries, 0xdec0de);
	let mut chance = Tries(seed | 1);
	for sample in samples {
		match decode(sample) {
			None => panic!("{}: a sample is not read", name),
			Some(Some(again)) => assert_eq!(
				&again, sample,
				"{}: a sample is written as other bytes",
				name
			),
			Some(None) => {}
		}
	}
	let (mut read, mut failures) = (0, Vec::new());
	let quiet = Quiet::new();
	for n in 0..tries {
		let of = chance.under(samples.len());
		let mut bytes = samples.get(of).cloned().unwrap_or_default();
		let (at, len) = (chance.under(bytes.len()), 1 + chance.under(64));
		let to = (at + len).min(bytes.len());
		let what = match chance.under(9) {
			0 if !bytes.is_empty() => {
				bytes[at] ^= 1 << chance.under(8);
				"a bit turned"
			}
			1 if !bytes.is_empty() => {
				bytes[at] = chance.next() as u8;
				"a byte made another"
			}
			2 => {
				bytes[at.min(to)..to].fill_with(|| chance.next() as u8);
				"bytes made others"
			}
			3 => {
				bytes.truncate(at);
				"cut short"
			}
			4 => {
				bytes.extend((0..len).map(|_| chance.next() as u8));
				"made longer"
			}
			5 => {
				bytes[at.min(to)..to].fill(0xff);
				"bytes all set"
			}
			6 if !bytes.is_empty() => {
				let run = bytes[at..to].to_vec();
				bytes.splice(at..at, run);
				"bytes said twice"
			}
			7 if !samples.is_empty() => {
				let other = &samples[chance.under(samples.len())];
				let cut = chance.under(other.len());
				bytes.truncate(at);
				bytes.extend_from_slice(&other[cut.min(other.len())..]);
				"the end of another put after"
			}
			_ => {
				bytes = (0..chance.under(256))
					.map(|_| chance.next() as u8)
					.collect();
				"of no pattern"
			}
		};
		let tried = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decode(&bytes)));
		match tried {
			Err(_) => failures.push(format!("try {} ({}): came to a stop", n, what)),
			Ok(Some(Some(again))) if again != bytes => {
				let same = again.iter().zip(&bytes).take_while(|(a, b)| a == b).count();
				failures.push(format!(
					"try {} ({}) of sample {}: read, and written as other bytes: from byte {}, \
					 {:02x?} read and {:02x?} written; {} bytes read, {} written",
					n,
					what,
					of,
					same,
					&bytes[same..(same + 8).min(bytes.len())],
					&again[same..(same + 8).min(again.len())],
					bytes.len(),
					again.len()
				));
			}
			Ok(Some(_)) => read += 1,
			Ok(None) => {}
		}
		if failures.len() >= 20 {
			break;
		}
	}
	drop(quiet);
	assert!(
		failures.is_empty(),
		"{} (seed {}): {} failures\n{}",
		name,
		seed,
		failures.len(),
		failures.join("\n")
	);
	read
}

#[cfg(test)]
mod test {
	#[cfg(unix)]
	#[test]
	fn testing_sweep() {
		// A directory of a test that is old enough to be left over is
		// taken away, and one that is not is left.
		use crate::testing::sweep;
		use std::fs::File;
		use std::time::{Duration, SystemTime};
		let old = scratch("testing_sweep_old");
		let new = scratch("testing_sweep_new");
		for dir in [&old, &new] {
			std::fs::create_dir_all(dir.join("inner")).unwrap();
		}
		let long_ago = SystemTime::now() - Duration::from_secs(2 * 3600);
		File::open(&old).unwrap().set_modified(long_ago).unwrap();
		sweep();
		assert!(!old.exists());
		assert!(new.exists());
		drop(Removed(new));
	}

	use crate::testing::{PREFIX, Removed, scratch};

	#[test]
	fn testing_scratch() {
		let dir = scratch("testing_scratch");
		assert_eq!(dir, scratch("testing_scratch"));
		assert_ne!(dir, scratch("another"));
		assert_eq!(dir.parent(), Some(std::env::temp_dir().as_path()));
		let name = dir.file_name().unwrap().to_str().unwrap();
		let pid = std::process::id();
		assert_eq!(name, format!("{}{}-testing_scratch", PREFIX, pid));

		// It is taken away with what is in it.
		std::fs::create_dir_all(dir.join("inner")).unwrap();
		std::fs::write(dir.join("inner").join("file"), b"x").unwrap();
		drop(Removed(dir.clone()));
		assert!(!dir.exists());
	}
}
