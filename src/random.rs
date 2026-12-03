//! Random bytes, from the kernel: what `/dev/urandom` gives, which is fit
//! for keys and for anything else that must not be guessed.

use crate::error::Error;
use std::fs::File;
use std::io::Read;

/// `N` random bytes.
pub fn bytes<const N: usize>() -> Result<[u8; N], Error> {
	let mut bytes = [0; N];
	File::open("/dev/urandom")?.read_exact(&mut bytes)?;
	Ok(bytes)
}

#[cfg(test)]
mod test {
	use crate::random;

	#[test]
	fn random_bytes() {
		let a: [u8; 32] = random::bytes().unwrap();
		let b: [u8; 32] = random::bytes().unwrap();
		assert_ne!(a, b);
		assert_ne!(a, [0; 32]);
		let none: [u8; 0] = random::bytes().unwrap();
		assert_eq!(none, []);
	}
}
