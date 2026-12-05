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
