//! Random bytes, fit for keys and for anything else that must not be
//! guessed.
//!
//! The system is asked for a seed once, and what is given out after that
//! is made from the seed with BLAKE3: to give out bytes costs no call to
//! the system, and cannot fail once the seed is had. The one part that
//! differs from system to system is where the seed comes from: [`seed`].
//!
//! The generator keeps a key of 32 bytes. For each lot of bytes that is
//! asked for, the key is used twice, as the key of a keyed hash: once to
//! make the key that takes its place, and once to make the bytes. The key
//! that made them is then gone, so one who comes to read the memory of
//! the node cannot work out what was given out before.

use crate::blake3::{self, Hasher, KEY_LEN};
#[cfg(windows)]
use crate::error::Code;
use crate::error::Error;
use std::sync::{Mutex, MutexGuard};

/// What a seed is hashed with to make the first key, so that the key is
/// not one that is used for anything else.
const CONTEXT: &str = "tabminer 2026-12-03 random generator";

/// What the key is hashed with to make the key that takes its place.
const NEXT: &[u8] = &[0];

/// What the key is hashed with to make the bytes that are given out.
const OUT: &[u8] = &[1];

/// How often, in milliseconds, the system is asked for more to mix in.
const REFRESH_EVERY: u64 = 60_000;

/// A generator of random bytes. Two that are made from one seed give out
/// the same bytes, so a test can know what is to come.
pub struct Rng {
	key: [u8; KEY_LEN],
}

impl Rng {
	/// A generator that begins from `seed`.
	pub fn from_seed(seed: &[u8; KEY_LEN]) -> Self {
		Self {
			key: blake3::derive_key(CONTEXT, seed),
		}
	}

	/// Fills `out` with random bytes.
	pub fn fill(&mut self, out: &mut [u8]) {
		let key = self.key;
		self.key = blake3::keyed_hash(&key, NEXT);
		Hasher::new_keyed(&key).update(OUT).finalize_xof(out);
	}

	/// `N` random bytes.
	pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
		let mut bytes = [0; N];
		self.fill(&mut bytes);
		bytes
	}

	/// Mixes `more` in with what the generator has. What it gives out
	/// after is no easier to guess than it was, whatever `more` is, and
	/// as hard to guess as `more` if what it had was known.
	pub fn mix(&mut self, more: &[u8; KEY_LEN]) {
		self.key = blake3::keyed_hash(&self.key, more);
	}
}

/// The generator that the node uses, and when it last had more mixed in.
struct Shared {
	rng: Rng,
	mixed: u64,
}

impl Shared {
	/// Whether it is time, at `now`, to mix more in. A clock that has
	/// gone back makes it time as well as one that has gone on.
	fn due(&self, now: u64) -> bool {
		now.abs_diff(self.mixed) >= REFRESH_EVERY
	}
}

/// The generator of the node: none until the first bytes are asked for.
static SHARED: Mutex<Option<Shared>> = Mutex::new(None);

/// The generator of the node, to be used by one thread at a time. It is
/// taken even from a thread that died with it: nothing is done with it
/// held that leaves it half changed.
fn shared() -> MutexGuard<'static, Option<Shared>> {
	SHARED.lock().unwrap_or_else(|dead| dead.into_inner())
}

/// `N` random bytes. It can fail only the first time it is called, when
/// the system is asked for the seed.
pub fn bytes<const N: usize>() -> Result<[u8; N], Error> {
	let mut shared = shared();
	if shared.is_none() {
		*shared = Some(Shared {
			rng: Rng::from_seed(&seed()?),
			mixed: 0,
		});
	}
	// It is there: it was put there if it was not.
	Ok(shared.as_mut().map_or([0; N], |shared| shared.rng.bytes()))
}

/// Asks the system for more to mix in with what the generator has, if it
/// is time to at `now`, in milliseconds: so that two copies of a node,
/// as there are when a machine is copied while it runs, do not go on to
/// give out the same bytes. It is to be called every so often. Whether
/// more was mixed in is returned.
pub fn refresh(now: u64) -> Result<bool, Error> {
	let mut shared = shared();
	let Some(shared) = shared.as_mut() else {
		// There is nothing to mix in with: the seed is yet to be had.
		return Ok(false);
	};
	if !shared.due(now) {
		return Ok(false);
	}
	// The time is kept first: if the system has nothing to give, it is
	// not asked again until the time comes round.
	shared.mixed = now;
	shared.rng.mix(&seed()?);
	Ok(true)
}

/// A seed from the system: what `/dev/urandom` gives.
#[cfg(unix)]
fn seed() -> Result<[u8; KEY_LEN], Error> {
	use std::fs::File;
	use std::io::Read;

	let mut seed = [0; KEY_LEN];
	File::open("/dev/urandom")?.read_exact(&mut seed)?;
	Ok(seed)
}

/// A seed from the system: what `BCryptGenRandom` gives, from the
/// generator that the system prefers.
#[cfg(windows)]
fn seed() -> Result<[u8; KEY_LEN], Error> {
	#[link(name = "bcrypt")]
	unsafe extern "system" {
		fn BCryptGenRandom(algorithm: *mut u8, buffer: *mut u8, len: u32, flags: u32) -> i32;
	}
	/// No algorithm is named: the one the system prefers is used.
	const USE_SYSTEM_PREFERRED_RNG: u32 = 2;

	let mut seed = [0u8; KEY_LEN];
	// SAFETY: the buffer is `seed`, which is there for the whole of the
	// call and is as long as the length that is given with it; and no
	// algorithm is to be given when the flag is the one that is.
	let status = unsafe {
		BCryptGenRandom(
			std::ptr::null_mut(),
			seed.as_mut_ptr(),
			KEY_LEN as u32,
			USE_SYSTEM_PREFERRED_RNG,
		)
	};
	// What is not below zero is success.
	if status < 0 {
		// The status is not a number that the rest of the system knows
		// an error by: what is told is that it failed.
		return Err(Code::Io(std::io::ErrorKind::Other).into());
	}
	Ok(seed)
}

#[cfg(not(any(unix, windows)))]
compile_error!("random.rs: there is no seed() for this system yet");

#[cfg(test)]
mod test {
	use crate::blake3::{self, Hasher};
	use crate::display;
	use crate::random::{self, REFRESH_EVERY, Rng, Shared};

	#[test]
	fn random_bytes() {
		let a: [u8; 32] = random::bytes().unwrap();
		let b: [u8; 32] = random::bytes().unwrap();
		assert_ne!(a, b);
		assert_ne!(a, [0; 32]);
		let none: [u8; 0] = random::bytes().unwrap();
		assert_eq!(none, []);
	}

	#[test]
	fn random_from_seed() {
		// One seed, the same bytes: and not the same bytes twice.
		let mut a = Rng::from_seed(&[7; 32]);
		let mut b = Rng::from_seed(&[7; 32]);
		let first: [u8; 32] = a.bytes();
		assert_eq!(first, b.bytes::<32>());
		let second: [u8; 32] = a.bytes();
		assert_eq!(second, b.bytes::<32>());
		assert_ne!(first, second);
		// Another seed, other bytes.
		let mut c = Rng::from_seed(&[8; 32]);
		assert_ne!(first, c.bytes::<32>());
	}

	#[test]
	fn random_known() {
		// What is given out is what it is said to be made of.
		let key = blake3::derive_key(random::CONTEXT, &[7; 32]);
		let mut first = [0u8; 100];
		Hasher::new_keyed(&key)
			.update(&[1])
			.finalize_xof(&mut first);
		let key = blake3::keyed_hash(&key, &[0]);
		let mut second = [0u8; 5];
		Hasher::new_keyed(&key)
			.update(&[1])
			.finalize_xof(&mut second);
		let mut rng = Rng::from_seed(&[7; 32]);
		assert_eq!(rng.bytes::<100>(), first);
		assert_eq!(rng.bytes::<5>(), second);
		// And it is what it was when this was written.
		let mut rng = Rng::from_seed(&[0; 32]);
		assert_eq!(
			display::hex(&rng.bytes::<16>()),
			"f4ebe84633669a3a35e1502bd97706ca"
		);
		assert_eq!(
			display::hex(&rng.bytes::<16>()),
			"dea72be63fb3f6c0baa3c4ef79491d26"
		);
	}

	#[test]
	fn random_lengths() {
		// A short lot is the start of a long one from the same key, and
		// each lot moves the generator on by one whatever its length.
		let mut a = Rng::from_seed(&[1; 32]);
		let mut b = Rng::from_seed(&[1; 32]);
		let long: [u8; 200] = a.bytes();
		let short: [u8; 3] = b.bytes();
		assert_eq!(long[..3], short);
		assert_eq!(a.bytes::<0>(), []);
		b.fill(&mut []);
		assert_eq!(a.bytes::<8>(), b.bytes::<8>());
	}

	#[test]
	fn random_mix() {
		let mut plain = Rng::from_seed(&[1; 32]);
		let mut mixed = Rng::from_seed(&[1; 32]);
		let mut same = Rng::from_seed(&[1; 32]);
		let mut other = Rng::from_seed(&[1; 32]);
		mixed.mix(&[2; 32]);
		same.mix(&[2; 32]);
		other.mix(&[3; 32]);
		let bytes: [u8; 32] = mixed.bytes();
		assert_ne!(bytes, plain.bytes::<32>());
		assert_eq!(bytes, same.bytes::<32>());
		assert_ne!(bytes, other.bytes::<32>());
	}

	#[test]
	fn random_refresh_due() {
		let mut shared = Shared {
			rng: Rng::from_seed(&[0; 32]),
			mixed: 0,
		};
		assert!(!shared.due(REFRESH_EVERY - 1));
		assert!(shared.due(REFRESH_EVERY));
		shared.mixed = 1_000_000;
		assert!(!shared.due(1_000_000));
		assert!(!shared.due(1_000_000 + REFRESH_EVERY - 1));
		assert!(shared.due(1_000_000 + REFRESH_EVERY));
		// The clock went back.
		assert!(!shared.due(1_000_000 - REFRESH_EVERY + 1));
		assert!(shared.due(1_000_000 - REFRESH_EVERY));
	}

	#[test]
	fn random_refresh() {
		// Other tests share the generator and may refresh it too, so
		// only what holds whatever they do is looked for: bytes are
		// still given out, and they are not the same ones.
		let a: [u8; 32] = random::bytes().unwrap();
		random::refresh(u64::MAX).unwrap();
		random::refresh(u64::MAX).unwrap();
		let b: [u8; 32] = random::bytes().unwrap();
		assert_ne!(a, b);
	}
}
